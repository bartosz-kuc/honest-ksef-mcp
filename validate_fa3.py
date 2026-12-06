# SPDX-FileCopyrightText: 2026 Bartosz Kuć
# SPDX-License-Identifier: MIT
"""Local FA(3) XSD validation helper (dev/test only — not imported by the MCP)."""
import os

from lxml import etree

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_DIR = os.path.join(HERE, "schemas")
_ETD = "http://crd.gov.pl/xml/schematy/dziedzinowe/mf/2022/01/05/eD/DefinicjeTypy/"
_MAP = {
    _ETD + name: os.path.join(SCHEMA_DIR, name)
    for name in ("StrukturyDanych_v10-0E.xsd", "ElementarneTypyDanych_v10-0E.xsd", "KodyKrajow_v10-0E.xsd")
}

class _Resolver(etree.Resolver):
    def resolve(self, url, pubid, context):
        if url in _MAP:
            return self.resolve_filename(_MAP[url], context)
        return None

def load_schema():
    parser = etree.XMLParser(load_dtd=False, no_network=True)
    parser.resolvers.add(_Resolver())
    xsd_doc = etree.parse(os.path.join(SCHEMA_DIR, "FA-3.xsd"), parser)
    return etree.XMLSchema(xsd_doc)

def validate(xml_bytes):
    schema = load_schema()
    doc = etree.fromstring(xml_bytes)
    ok = schema.validate(doc)
    errs = [e.message for e in schema.error_log]
    return ok, errs

if __name__ == "__main__":
    import fa3
    sample = {
        "invoice_number": "TEST/2026/08/001", "issue_date": "2026-08-24",
        "created_at": "2026-08-24T10:00:00Z", "currency": "PLN", "system_info": "ksef-mcp",
        "sale_date": "2026-08-24",
        "seller": {"nip": "1111111111", "name": "Przykładowy Sprzedawca Jan Testowy", "address_l1": "ul. Testowa 1, 00-001 Warszawa"},
        "buyer": {"nip": "2222222222", "name": "Przykładowy Nabywca Sp. z o.o.", "address_l1": "ul. Przykładowa 2, 00-002 Warszawa"},
        "vat_summary": [{"rate": "23", "net": "1000.00", "vat": "230.00"}], "total_gross": "1230.00",
        "lines": [{"name": "Usługa przykładowa", "unit": "usł.", "qty": 1, "unit_net_price": "1000.00", "net": "1000.00", "vat_rate": "23"}],
    }
    ok, errs = validate(fa3.build_invoice_xml(sample))
    print("VALID:", ok)
    for e in errs: print(" -", e)
