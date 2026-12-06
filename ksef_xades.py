# SPDX-FileCopyrightText: 2026 Bartosz Kuć
# SPDX-License-Identifier: MIT
"""ksef_xades.py — XAdES self-signed authentication for the KSeF TEST env.

The KSeF *integration* (test) environment has no web login and no token UI:
you authenticate to the API with a XAdES-signed AuthTokenRequest, and it
accepts a self-generated certificate (subject carries the NIP). This module:

  1. mints a self-signed cert whose subject serialNumber = "TINPL-<NIP>"
     (OID 2.5.4.5, the pattern KSeF matches to a NIP),
  2. builds the AuthTokenRequest XML (ns .../auth/token/2.0),
  3. signs it XAdES-BES (enveloped, RSA-SHA256, SHA-256 digests) via signxml.

Only for test/demo. Production uses a real qualified signature / Profil
Zaufany-minted KSeF token, never this.
"""

from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import DigestAlgorithm, SignatureMethod
from signxml.xades import XAdESSigner

AUTH_NS = "http://ksef.mf.gov.pl/auth/token/2.0"


def make_self_signed_cert(nip: str, given_name: str = "Test", surname: str = "Testowy",
                          common_name: str | None = None):
    """Return (cert, private_key). Personal-cert shape: serialNumber = TINPL-<nip>."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.GIVEN_NAME, given_name),
        x509.NameAttribute(NameOID.SURNAME, surname),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, f"TINPL-{nip}"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name or f"{given_name} {surname}"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PL"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert, key


def save_cert(cert, key, cert_path: str, key_path: str) -> None:
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))


def build_auth_token_request(challenge: str, nip: str) -> bytes:
    root = etree.Element(f"{{{AUTH_NS}}}AuthTokenRequest", nsmap={None: AUTH_NS})
    etree.SubElement(root, f"{{{AUTH_NS}}}Challenge").text = challenge
    ctx = etree.SubElement(root, f"{{{AUTH_NS}}}ContextIdentifier")
    etree.SubElement(ctx, f"{{{AUTH_NS}}}Nip").text = nip
    etree.SubElement(root, f"{{{AUTH_NS}}}SubjectIdentifierType").text = "certificateSubject"
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def sign_auth_request(xml_bytes: bytes, cert, key) -> bytes:
    """Enveloped XAdES-BES over the AuthTokenRequest, RSA-SHA256 / SHA-256."""
    doc = etree.fromstring(xml_bytes)
    signer = XAdESSigner(
        signature_algorithm=SignatureMethod.RSA_SHA256,
        digest_algorithm=DigestAlgorithm.SHA256,
    )
    signed = signer.sign(doc, key=key, cert=[cert])
    return etree.tostring(signed, xml_declaration=True, encoding="UTF-8")
