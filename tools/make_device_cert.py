"""Create a P-256 leaf for owned Awair devices using mitmproxy's eMudhra chain."""

import argparse
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from mitmproxy import certs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("state/awair-p256.pem"))
    parser.add_argument("--issuer-chain", choices=["aaa", "emsign"], default="aaa")
    parser.add_argument("--common-name", default="ota.awair.is")
    parser.add_argument("--leaf-key", choices=["p256", "rsa"], default="p256")
    parser.add_argument("--subject-from", type=Path,
                        help="Copy the public upstream leaf's subject and DNS SANs for compatibility tests.")
    parser.add_argument("--name-check-probe", action="store_true",
                        help="Deliberately invalid signature with the real issuer DN: test broken name-only validation.")
    args = parser.parse_args()
    os.umask(0o077)
    chain = x509.load_pem_x509_certificates(certs.EMUDHRA_CHAIN_PEM)
    # Send a single valid path. Embedded stacks may not perform alternate-path
    # building and may have small certificate-chain buffers.
    chain = [chain[-1]] if args.issuer_chain == "aaa" else chain[:-1]
    ca_key = serialization.load_pem_private_key(certs.EMUDHRA_CHAIN_PEM, password=None)
    leaf_key = (rsa.generate_private_key(public_exponent=65537, key_size=2048)
                if args.leaf_key == "rsa" else ec.generate_private_key(ec.SECP256R1()))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.common_name)])
    dns_names = list(dict.fromkeys((args.common_name, "timeserver.awair.is", "ota.awair.is",
                                   "*.awair.is", "awair.is", "*.getawair.com", "getawair.com", "missing-sni.invalid")))
    if args.subject_from:
        source = x509.load_pem_x509_certificate(args.subject_from.read_bytes())
        subject = source.subject
        dns_names = source.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    if args.name_check_probe:
        if args.leaf_key != "rsa" or not args.subject_from:
            parser.error("name-check probe requires --leaf-key rsa and --subject-from")
        chain = [x509.load_pem_x509_certificate(Path(name).read_bytes()) for name in
                 ("state/ota-intermediate.pem", "state/ota-legacy-root.pem")]
        ca_key = leaf_key  # Intentionally cannot validate against the claimed issuer.
    now = datetime.now(timezone.utc)
    leaf = (x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(chain[0].subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                        key_encipherment=args.leaf_key == "rsa", data_encipherment=False,
                                        key_agreement=False, key_cert_sign=False, crl_sign=False,
                                        encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in dns_names]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                chain[0].extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    pem += leaf.public_bytes(serialization.Encoding.PEM)
    pem += b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in chain)
    args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    args.output.write_bytes(pem)
    args.output.chmod(0o600)
    kind = "INVALID-SIGNATURE NAME-CHECK PROBE" if args.name_check_probe else args.issuer_chain
    print(f"Wrote {args.leaf_key} leaf and {kind} chain to {args.output}")


if __name__ == "__main__":
    main()
