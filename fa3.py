# SPDX-FileCopyrightText: 2026 Bartosz Kuć
# SPDX-License-Identifier: MIT
"""fa3.py — builder for Polish FA(3) structured-invoice XML (KSeF 2.0).

Produces XML valid against the official schema
    http://crd.gov.pl/wzor/2025/06/25/13775/  (schemat_FA(3)_v1-0E.xsd)

Scope: domestic B2B VAT invoices (RodzajFaktury=VAT) with one or more lines,
grouped into the standard VAT-rate buckets. This covers the ordinary JDG
services invoice. Correction / advance / margin invoices are intentionally
out of scope for now (raise NotImplementedError paths are avoided — callers
pass VAT=VAT only).

The whole document lives in a single default namespace; element order follows
the XSD sequence exactly (order is strict and enforced by KSeF validation).

No third-party dependencies — stdlib xml.etree only.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from decimal import ROUND_HALF_UP, Decimal

NS = "http://crd.gov.pl/wzor/2025/06/25/13775/"

# Map a human VAT-rate token to the FA(3) P_13_x / P_14_x bucket index.
# Per schema: 1 = 23% (stawka podstawowa), 2 = 8%, 3 = 5%, 4 = 0% (0 KR/WDT/EX),
# 5 = zwolnione (zw) — net only, no VAT field.
_RATE_BUCKET = {
    "23": 1, "22": 1,
    "8": 2, "7": 2,
    "5": 3,
    "0": 4, "0 KR": 4, "0 WDT": 4, "0 EX": 4,
    "zw": 5,
}


def _d(value) -> Decimal:
    """Coerce to Decimal with 2-dp bankers-free (HALF_UP) rounding."""
    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _money(value) -> str:
    return f"{_d(value):.2f}"


def _sub(parent: ET.Element, tag: str, text: str | None = None) -> ET.Element:
    el = ET.SubElement(parent, tag)
    if text is not None:
        el.text = text
    return el


def _add_podmiot_addr(parent: ET.Element, addr: dict) -> None:
    a = _sub(parent, "Adres")
    _sub(a, "KodKraju", addr.get("country", "PL"))
    _sub(a, "AdresL1", addr["address_l1"])
    if addr.get("address_l2"):
        _sub(a, "AdresL2", addr["address_l2"])


def _build_seller(root: ET.Element, seller: dict) -> None:
    p = _sub(root, "Podmiot1")
    di = _sub(p, "DaneIdentyfikacyjne")
    _sub(di, "NIP", seller["nip"])
    _sub(di, "Nazwa", seller["name"])
    _add_podmiot_addr(p, seller)
    contacts = [c for c in (seller.get("email"), seller.get("phone")) if c]
    if contacts:
        dk = _sub(p, "DaneKontaktowe")
        if seller.get("email"):
            _sub(dk, "Email", seller["email"])
        if seller.get("phone"):
            _sub(dk, "Telefon", seller["phone"])


def _build_buyer(root: ET.Element, buyer: dict) -> None:
    p = _sub(root, "Podmiot2")
    di = _sub(p, "DaneIdentyfikacyjne")
    # Choice: NIP | KodUE+NrVatUE | KodKraju+NrID | BrakID
    if buyer.get("nip"):
        _sub(di, "NIP", buyer["nip"])
    elif buyer.get("vat_ue"):
        _sub(di, "KodUE", buyer["vat_ue_country"])
        _sub(di, "NrVatUE", buyer["vat_ue"])
    else:
        _sub(di, "BrakID", "1")
    _sub(di, "Nazwa", buyer["name"])
    if buyer.get("address_l1"):
        _add_podmiot_addr(p, buyer)
    # JST + GV are mandatory in Podmiot2: 1=tak, 2=nie. A normal company buyer
    # is neither a jednostka samorzadu terytorialnego nor a VAT-group member.
    _sub(p, "JST", buyer.get("jst", "2"))
    _sub(p, "GV", buyer.get("gv", "2"))


def _vat_summary_from_lines(lines: list[dict]) -> list[dict]:
    """Group lines by rate → [{rate, net, vat}], VAT derived per-rate as net*rate.
    For gross-anchored invoices, pass explicit vat_summary instead.
    """
    buckets: dict[str, Decimal] = {}
    for ln in lines:
        rate = str(ln["vat_rate"])
        net = _d(ln.get("net", Decimal(str(ln["qty"])) * Decimal(str(ln["unit_net_price"]))))
        buckets[rate] = buckets.get(rate, Decimal(0)) + net
    out = []
    for rate, net in buckets.items():
        if rate in ("zw", "0", "0 KR", "0 WDT", "0 EX", "oo"):
            vat = Decimal(0)
        else:
            vat = _d(net * Decimal(rate) / Decimal(100))
        out.append({"rate": rate, "net": _d(net), "vat": vat})
    return out


def build_invoice_xml(inv: dict) -> bytes:
    """Build FA(3) invoice XML. Returns UTF-8 bytes.

    inv keys:
      invoice_number, issue_date (YYYY-MM-DD), issue_place?, sale_date? (P_6),
      currency (default PLN), system_info?,
      seller {nip,name,address_l1,address_l2?,country?,email?,phone?},
      buyer  {nip?|vat_ue+vat_ue_country?, name, address_l1?, ...},
      lines  [{name, unit, qty, unit_net_price, net?, vat_rate}],
      vat_summary? [{rate, net, vat}]  # overrides per-rate derivation (gross-anchored)
      total_gross?  # P_15; else derived from summary
      notes? [str]  # DodatkowyOpis
    """
    ET.register_namespace("", NS)
    root = ET.Element(f"{{{NS}}}Faktura")

    # --- Naglowek ---
    nag = _sub(root, "Naglowek")
    kf = _sub(nag, "KodFormularza", "FA")
    kf.set("kodSystemowy", "FA (3)")
    kf.set("wersjaSchemy", "1-0E")
    _sub(nag, "WariantFormularza", "3")
    _sub(nag, "DataWytworzeniaFa", inv["created_at"])  # ISO 8601 with TZ
    if inv.get("system_info"):
        _sub(nag, "SystemInfo", inv["system_info"])

    # --- Podmiot1 (seller) / Podmiot2 (buyer) ---
    _build_seller(root, inv["seller"])
    _build_buyer(root, inv["buyer"])

    # --- Fa ---
    fa = _sub(root, "Fa")
    _sub(fa, "KodWaluty", inv.get("currency", "PLN"))
    _sub(fa, "P_1", inv["issue_date"])
    if inv.get("issue_place"):
        _sub(fa, "P_1M", inv["issue_place"])
    _sub(fa, "P_2", inv["invoice_number"])

    # P_6 (data dokonania/zakończenia dostawy lub wykonania usługi) — the choice
    # (P_6 | OkresFa) sits *before* the P_13/P_14 rate sequences in the schema.
    if inv.get("sale_date"):
        _sub(fa, "P_6", inv["sale_date"])

    summary = inv.get("vat_summary") or _vat_summary_from_lines(inv["lines"])
    # Emit rate buckets in schema order (bucket 1..5).
    by_bucket: dict[int, dict] = {}
    for row in summary:
        b = _RATE_BUCKET.get(str(row["rate"]))
        if b is None:
            raise ValueError(f"Unsupported VAT rate for bucket mapping: {row['rate']!r}")
        by_bucket[b] = row
    for b in (1, 2, 3, 4):
        if b in by_bucket:
            _sub(fa, f"P_13_{b}", _money(by_bucket[b]["net"]))
            _sub(fa, f"P_14_{b}", _money(by_bucket[b]["vat"]))
    if 5 in by_bucket:  # zwolnione — net only
        _sub(fa, "P_13_5", _money(by_bucket[5]["net"]))

    if inv.get("total_gross") is not None:
        gross = _d(inv["total_gross"])
    else:
        gross = sum((_d(r["net"]) + _d(r["vat"]) for r in summary), Decimal(0))
    _sub(fa, "P_15", _money(gross))

    # --- Adnotacje (all mandatory; "2"=nie / negative markers) ---
    adn = _sub(fa, "Adnotacje")
    _sub(adn, "P_16", inv.get("p_16", "2"))    # metoda kasowa
    _sub(adn, "P_17", inv.get("p_17", "2"))    # samofakturowanie
    _sub(adn, "P_18", inv.get("p_18", "2"))    # odwrotne obciazenie
    _sub(adn, "P_18A", inv.get("p_18a", "2"))  # MPP / split payment
    zw = _sub(adn, "Zwolnienie")
    _sub(zw, "P_19N", "1")                       # brak zwolnienia
    nst = _sub(adn, "NoweSrodkiTransportu")
    _sub(nst, "P_22N", "1")                      # nie dotyczy nowych srodkow transportu
    _sub(adn, "P_23", inv.get("p_23", "2"))    # procedura uproszczona (art. 138f)
    pm = _sub(adn, "PMarzy")
    _sub(pm, "P_PMarzyN", "1")                   # nie dotyczy procedury marzy

    _sub(fa, "RodzajFaktury", inv.get("invoice_kind", "VAT"))

    # --- Dane korekty (tylko dla RodzajFaktury KOR/KOR_ZAL/KOR_ROZ) ---
    # Kolejnosc wg XSD: PrzyczynaKorekty, TypKorekty, DaneFaKorygowanej{...} —
    # po RodzajFaktury, przed FaWiersz.
    corr = inv.get("correction")
    if corr:
        if corr.get("reason"):
            _sub(fa, "PrzyczynaKorekty", corr["reason"])
        if corr.get("type") is not None:
            _sub(fa, "TypKorekty", str(corr["type"]))
        for c in corr.get("corrected", []):
            d = _sub(fa, "DaneFaKorygowanej")
            _sub(d, "DataWystFaKorygowanej", c["issue_date"])
            _sub(d, "NrFaKorygowanej", c["number"])
            if c.get("ksef_number"):
                _sub(d, "NrKSeF", "1")  # znacznik: faktura korygowana ma numer KSeF
                _sub(d, "NrKSeFFaKorygowanej", c["ksef_number"])
            else:
                _sub(d, "NrKSeFN", "1")  # faktura korygowana wystawiona poza KSeF

    # --- FaWiersz (lines) ---
    for i, ln in enumerate(inv["lines"], start=1):
        w = _sub(fa, "FaWiersz")
        _sub(w, "NrWierszaFa", str(i))
        _sub(w, "P_7", ln["name"])                          # nazwa towaru/uslugi
        if ln.get("unit"):
            _sub(w, "P_8A", ln["unit"])                     # jednostka miary
        if ln.get("qty") is not None:
            _sub(w, "P_8B", f"{Decimal(str(ln['qty'])):.4f}")  # ilosc (4 dp)
        if ln.get("unit_net_price") is not None:
            _sub(w, "P_9A", _money(ln["unit_net_price"]))   # cena jedn. netto
        net = ln.get("net")
        if net is None and ln.get("qty") is not None and ln.get("unit_net_price") is not None:
            net = _d(Decimal(str(ln["qty"])) * Decimal(str(ln["unit_net_price"])))
        if net is not None:
            _sub(w, "P_11", _money(net))                    # wartosc netto
        _sub(w, "P_12", str(ln["vat_rate"]))               # stawka podatku

    # --- Platnosc (optional payment block; order: Termin, FormaPlatnosci, RachunekBankowy) ---
    pay = inv.get("payment")
    if pay:
        p = _sub(fa, "Platnosc")
        if pay.get("due_date"):
            tp = _sub(p, "TerminPlatnosci")
            _sub(tp, "Termin", pay["due_date"])
        if pay.get("form"):
            _sub(p, "FormaPlatnosci", str(pay["form"]))     # 6 = przelew
        if pay.get("account"):
            rb = _sub(p, "RachunekBankowy")
            _sub(rb, "NrRB", pay["account"])
            if pay.get("bank_name"):
                _sub(rb, "NazwaBanku", pay["bank_name"])

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


if __name__ == "__main__":
    # smoke print
    sample = {
        "invoice_number": "TEST/2026/08/001",
        "issue_date": "2026-08-24",
        "created_at": "2026-08-24T10:00:00Z",
        "currency": "PLN",
        "system_info": "ksef-mcp",
        "seller": {"nip": "1111111111", "name": "Przykładowy Sprzedawca Jan Testowy",
                   "address_l1": "ul. Testowa 1, 00-001 Warszawa"},
        "buyer": {"nip": "2222222222", "name": "Przykładowy Nabywca Sp. z o.o.",
                  "address_l1": "ul. Przykładowa 2, 00-002 Warszawa"},
        "vat_summary": [{"rate": "23", "net": "1000.00", "vat": "230.00"}],
        "total_gross": "1230.00",
        "lines": [{"name": "Usługa przykładowa", "unit": "usł.",
                   "qty": 1, "unit_net_price": "1000.00", "net": "1000.00", "vat_rate": "23"}],
    }
    print(build_invoice_xml(sample).decode("utf-8"))
