#!/usr/bin/env python3
"""
Automate ACM certificate renewals via DigiCert duplicate issuance.

This script looks for ACM certificates that are approaching expiration,
requests duplicates from DigiCert using a provided CSR, stores the renewed
artifacts on disk, and optionally uploads them back into ACM.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import boto3
import botocore.exceptions
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


LOGGER = logging.getLogger("acm_renewal")

DEFAULT_ACCOUNTS_FILE = Path("accounts")
DEFAULT_CSR_DIR = Path("aws/csr")
DEFAULT_OUTPUT_DIR = Path("certs")
DEFAULT_REGION = "us-west-2"
DIGICERT_API_KEY_ENV = "DIGICERT_API_KEY"
DEFAULT_MODE = "before"
REQUEST_TIMEOUT_SECONDS = 30

# Domain mapping fallback (can be overridden via JSON mapping file)
DEFAULT_DOMAIN_ORDER_MAP: Dict[str, str] = {
    "matson.com": "271073226",
    "ibs.pp.matson.com": "1366264360",
    "matsonlogisticschina.com.cn": "1366200065",
    "spanalaska.com": "1366187289",
    "matson.com.cn": "1264455123",
    "ibs.matson.com": "1232628957",
    "chinamatson.com": "1366189017",
    "matson.us": "1391063896",
    "bi.pp.matson.com": "1366264360",
}


def configure_logging(verbose: bool, log_file: Optional[Path]) -> None:
    """Configure console and optional file logging."""
    handlers: List[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=handlers,
    )


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Renew ACM certificates via DigiCert duplicate issuance."
    )
    parser.add_argument(
        "--date",
        dest="target_date",
        help="Target expiration date (YYYY-MM-DD). Required unless provided interactively.",
    )
    parser.add_argument(
        "--mode",
        choices={"before", "exact", "month"},
        default=DEFAULT_MODE,
        help="Expiration filtering mode. Default: before",
    )
    parser.add_argument(
        "--profile",
        action="append",
        dest="profiles",
        help="AWS profile to check (can be passed multiple times). "
        "If omitted, profiles are read from the accounts file.",
    )
    parser.add_argument(
        "--accounts-file",
        type=Path,
        default=DEFAULT_ACCOUNTS_FILE,
        help=f"Path to file containing AWS profiles (default: {DEFAULT_ACCOUNTS_FILE}).",
    )
    parser.add_argument(
        "--default-region",
        default=DEFAULT_REGION,
        help=f"Fallback AWS region when a profile has no default (default: {DEFAULT_REGION}).",
    )
    parser.add_argument(
        "--csr-dir",
        type=Path,
        default=DEFAULT_CSR_DIR,
        help=f"Directory to read/write CSRs and private keys (default: {DEFAULT_CSR_DIR}).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Directory to write renewed certificate chains (default: {DEFAULT_OUTPUT_DIR}).",
    )
    parser.add_argument(
        "--mapping-file",
        type=Path,
        help="Optional JSON file mapping domain names to DigiCert order IDs.",
    )
    parser.add_argument(
        "--auto-upload",
        action="store_true",
        help="Skip upload confirmation prompt and import renewed certificates into ACM automatically.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Skip DigiCert duplicate requests and ACM uploads (useful for testing discovery logic).",
    )
    parser.add_argument(
        "--always-check-east",
        action="store_true",
        help="Always check us-east-1 in addition to the resolved region.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=REQUEST_TIMEOUT_SECONDS,
        help=f"HTTP timeout in seconds for DigiCert requests (default: {REQUEST_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        help="Optional log file path.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging.",
    )
    parser.add_argument(
        "--confirm-upload",
        dest="confirm_upload",
        action="store_true",
        help="Prompt for confirmation before uploading to ACM (default).",
    )
    parser.add_argument(
        "--no-confirm-upload",
        dest="confirm_upload",
        action="store_false",
        help="Do not prompt before uploading to ACM.",
    )
    parser.set_defaults(confirm_upload=True)

    args = parser.parse_args(argv)

    if not args.target_date:
        if sys.stdin.isatty():
            args.target_date = input("Enter target date (YYYY-MM-DD): ").strip()
        else:
            parser.error("--date is required when not running interactively.")

    return args


def parse_date(target_date: str) -> dt.datetime:
    """Parse a YYYY-MM-DD string to a naive datetime."""
    try:
        return dt.datetime.strptime(target_date, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError(f"Invalid date format '{target_date}'. Use YYYY-MM-DD.") from exc


def load_profiles(file_path: Path) -> List[str]:
    """Read AWS profile names from a file."""
    if not file_path.exists():
        LOGGER.warning("Profile file '%s' not found.", file_path)
        return []

    profiles = []
    with file_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            profile = line.strip()
            if profile and not profile.startswith("#"):
                profiles.append(profile)

    return profiles


def load_domain_mapping(mapping_file: Optional[Path]) -> Dict[str, str]:
    """Load domain to DigiCert order ID mapping."""
    if mapping_file is None:
        return DEFAULT_DOMAIN_ORDER_MAP

    if not mapping_file.exists():
        raise FileNotFoundError(f"Mapping file '{mapping_file}' does not exist.")

    with mapping_file.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if not isinstance(data, dict):
        raise ValueError("Mapping file must contain a JSON object.")
    return {str(key): str(value) for key, value in data.items()}


def ensure_directory(path: Path) -> None:
    """Ensure a directory exists."""
    path.mkdir(parents=True, exist_ok=True)


def generate_csr_and_key(
    csr_dir: Path, domain: str, san_list: Sequence[str]
) -> Tuple[str, str]:
    """Generate a new private key and CSR for the domain."""
    ensure_directory(csr_dir)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    csr_builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    )

    if san_list:
        csr_builder = csr_builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in san_list]),
            critical=False,
        )

    csr = csr_builder.sign(private_key, hashes.SHA256())

    key_path = csr_dir / f"{domain.replace('.', '_')}.key"
    csr_path = csr_dir / f"{domain.replace('.', '_')}.csr"

    key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    csr_bytes = csr.public_bytes(serialization.Encoding.PEM)

    key_path.write_bytes(key_bytes)
    os.chmod(key_path, 0o600)
    csr_path.write_bytes(csr_bytes)

    LOGGER.info("Generated new CSR and private key for %s", domain)
    return csr_bytes.decode("utf-8"), key_bytes.decode("utf-8")


def load_or_generate_csr(
    csr_dir: Path, domain: str, san_list: Sequence[str]
) -> Tuple[str, str]:
    """Return CSR and private key, generating if necessary."""
    ensure_directory(csr_dir)
    base_name = domain.replace(".", "_")
    csr_path = csr_dir / f"{base_name}.csr"
    key_path = csr_dir / f"{base_name}.key"

    if csr_path.exists() and key_path.exists():
        LOGGER.debug("Using cached CSR and key for %s", domain)
        return (
            csr_path.read_text(encoding="utf-8").strip(),
            key_path.read_text(encoding="utf-8").strip(),
        )

    return generate_csr_and_key(csr_dir, domain, san_list)


def map_domain_to_order(domain: str, mapping: Dict[str, str]) -> Optional[str]:
    """Return DigiCert order ID for the given domain, allowing suffix matches."""
    if domain in mapping:
        return mapping[domain]

    for base_domain, order_id in mapping.items():
        if domain.endswith("." + base_domain):
            return order_id

    return None


def list_expiring_certificates(
    acm_client: Any, target_date: dt.datetime, mode: str
) -> Iterable[Dict[str, Any]]:
    """Yield certificate details that match the expiration filter."""
    paginator = acm_client.get_paginator("list_certificates")
    for page in paginator.paginate(CertificateStatuses=["ISSUED"]):
        for cert in page.get("CertificateSummaryList", []):
            arn = cert["CertificateArn"]
            try:
                details = acm_client.describe_certificate(CertificateArn=arn)["Certificate"]
            except botocore.exceptions.ClientError as exc:
                LOGGER.error("Failed to describe certificate %s: %s", arn, exc)
                continue

            not_after: dt.datetime = details["NotAfter"].replace(tzinfo=None)

            if mode == "before" and not_after <= target_date:
                yield details
            elif mode == "exact" and not_after.date() == target_date.date():
                yield details
            elif mode == "month":
                month_start = dt.datetime(target_date.year, target_date.month, 1)
                if target_date.month == 12:
                    month_end = dt.datetime(target_date.year + 1, 1, 1)
                else:
                    month_end = dt.datetime(target_date.year, target_date.month + 1, 1)
                if month_start <= not_after < month_end:
                    yield details


def import_into_acm(
    acm_client: Any,
    cert_arn: str,
    certificate: str,
    certificate_chain: str,
    private_key: str,
    *,
    dry_run: bool,
) -> None:
    """Import renewed certificate into ACM."""
    if dry_run:
        LOGGER.info("Dry run: skipping ACM import for %s", cert_arn)
        return

    try:
        acm_client.import_certificate(
            CertificateArn=cert_arn,
            Certificate=certificate.encode("utf-8"),
            CertificateChain=certificate_chain.encode("utf-8") if certificate_chain else None,
            PrivateKey=private_key.encode("utf-8"),
        )
        LOGGER.info("Uploaded renewed certificate to ACM for %s", cert_arn)
    except botocore.exceptions.ClientError as exc:
        LOGGER.error("Failed to upload certificate to ACM for %s: %s", cert_arn, exc)


def save_certificate_chain(
    output_dir: Path,
    profile: str,
    common_name: str,
    cert_arn: str,
    chain_pems: Sequence[str],
) -> Path:
    """Persist the certificate chain to disk and return its path."""
    profile_dir = output_dir / profile / common_name.replace(".", "_")
    ensure_directory(profile_dir)

    filename = f"{cert_arn.split('/')[-1]}.pem"
    file_path = profile_dir / filename

    content = "\n".join(pem.strip().replace("\\r", "") for pem in chain_pems) + "\n"
    file_path.write_text(content, encoding="utf-8")
    LOGGER.info("Saved certificate chain to %s", file_path)
    return file_path


def request_duplicate_certificate(
    session: requests.Session,
    api_key: str,
    order_id: str,
    common_name: str,
    dns_names: Sequence[str],
    csr: str,
    timeout: int,
) -> Optional[Tuple[str, List[str]]]:
    """Request a duplicate certificate from DigiCert."""
    url = f"https://www.digicert.com/services/v2/order/certificate/{order_id}/duplicate"
    headers = {
        "X-DC-DEVKEY": api_key,
        "Content-Type": "application/json",
    }

    payload = {
        "certificate": {
            "common_name": common_name,
            "dns_names": [dns for dns in dns_names if dns and dns != common_name],
            "csr": csr,
            "server_platform": {"id": 45},
            "signature_hash": "sha256",
        }
    }

    try:
        response = session.post(url, headers=headers, json=payload, timeout=timeout)
        response.raise_for_status()
    except requests.RequestException as exc:
        LOGGER.error("DigiCert duplicate request failed for %s: %s", common_name, exc)
        return None

    try:
        response_data = response.json()
    except ValueError:
        LOGGER.error("DigiCert response for %s was not valid JSON. Status: %s", common_name, response.status_code)
        return None

    # The duplicate response may include certificate and chain details depending on account settings.
    certificate_pem = response_data.get("certificate", {}).get("pem")
    chain_entries = response_data.get("certificate_chain") or []
    chain_pems = [entry.get("pem", "") for entry in chain_entries if entry.get("pem")]

    if not certificate_pem:
        LOGGER.error("No certificate PEM returned for %s. Response: %s", common_name, response.text)
        return None

    return certificate_pem, chain_pems


def resolve_profiles(args: argparse.Namespace) -> List[str]:
    """Determine which AWS profiles to operate on."""
    if args.profiles:
        return args.profiles

    profiles = load_profiles(args.accounts_file)
    if not profiles:
        raise ValueError("No AWS profiles provided. Use --profile or populate the accounts file.")
    return profiles


def resolve_regions(session: boto3.session.Session, default_region: str, always_check_east: bool) -> List[str]:
    """Determine which regions to inspect for a given session."""
    region = session.region_name or default_region
    regions = [region]
    if always_check_east and region != "us-east-1":
        regions.append("us-east-1")
    elif region == "us-west-2":
        regions.append("us-east-1")
    return regions


def obtain_api_key() -> str:
    """Fetch DigiCert API key from environment."""
    api_key = os.getenv(DIGICERT_API_KEY_ENV)
    if not api_key:
        raise EnvironmentError(
            f"DigiCert API key not found. Set the {DIGICERT_API_KEY_ENV} environment variable."
        )
    return api_key


def renew_certificates(args: argparse.Namespace) -> int:
    """Main renewal loop."""
    try:
        target_date = parse_date(args.target_date)
    except ValueError as exc:
        LOGGER.error(exc)
        return 2

    try:
        mapping = load_domain_mapping(args.mapping_file)
    except (FileNotFoundError, ValueError) as exc:
        LOGGER.error("Failed to load domain mapping: %s", exc)
        return 2

    profiles: List[str]
    try:
        profiles = resolve_profiles(args)
    except ValueError as exc:
        LOGGER.error(exc)
        return 2

    if args.dry_run:
        LOGGER.info("Running in dry-run mode. No changes will be made.")

    api_key: Optional[str] = None
    if not args.dry_run:
        try:
            api_key = obtain_api_key()
        except EnvironmentError as exc:
            LOGGER.error(exc)
            return 2

    session = requests.Session()

    total_processed = 0
    total_errors = 0

    for profile in profiles:
        LOGGER.info("Processing AWS profile: %s", profile)
        try:
            aws_session = boto3.session.Session(profile_name=profile)
        except botocore.exceptions.ProfileNotFound as exc:
            LOGGER.error("Profile '%s' not found: %s", profile, exc)
            total_errors += 1
            continue

        regions = resolve_regions(aws_session, args.default_region, args.always_check_east)

        for region in regions:
            LOGGER.info("Checking region %s for profile %s", region, profile)
            acm_client = aws_session.client("acm", region_name=region)

            for cert in list_expiring_certificates(acm_client, target_date, args.mode):
                arn = cert["CertificateArn"]
                domain_name = cert.get("DomainName") or cert.get("SubjectAlternativeNames", [None])[0]
                sans = cert.get("SubjectAlternativeNames", [])
                if not domain_name:
                    LOGGER.warning("Certificate %s has no domain name. Skipping.", arn)
                    continue

                order_id = map_domain_to_order(domain_name, mapping)
                if not order_id:
                    LOGGER.warning(
                        "No DigiCert order ID mapped for %s (ARN: %s). Skipping.", domain_name, arn
                    )
                    continue

                total_processed += 1

                try:
                    csr, private_key = load_or_generate_csr(args.csr_dir, domain_name, sans)
                except Exception as exc:  # pylint: disable=broad-except
                    LOGGER.error("Failed to generate or load CSR for %s: %s", domain_name, exc)
                    total_errors += 1
                    continue

                if args.dry_run:
                    LOGGER.info("Dry run: would request duplicate for %s (order %s)", domain_name, order_id)
                    continue

                duplicate = request_duplicate_certificate(
                    session=session,
                    api_key=api_key,  # type: ignore[arg-type]
                    order_id=order_id,
                    common_name=domain_name,
                    dns_names=sans,
                    csr=csr,
                    timeout=args.timeout,
                )

                if not duplicate:
                    total_errors += 1
                    continue

                certificate_pem, chain_pems = duplicate
                save_certificate_chain(
                    args.output_dir,
                    profile=profile,
                    common_name=domain_name,
                    cert_arn=arn,
                    chain_pems=[certificate_pem, *chain_pems],
                )

                if args.auto_upload or not args.confirm_upload:
                    should_upload = True
                elif args.confirm_upload:
                    answer = input(
                        f"Upload renewed certificate to ACM for profile '{profile}' and domain '{domain_name}'? [y/N]: "
                    ).strip().lower()
                    should_upload = answer == "y"
                else:
                    should_upload = False

                if should_upload:
                    chain_body = "\n".join(chain_pems)
                    import_into_acm(
                        acm_client,
                        cert_arn=arn,
                        certificate=certificate_pem,
                        certificate_chain=chain_body,
                        private_key=private_key,
                        dry_run=args.dry_run,
                    )
                else:
                    LOGGER.info("Skipped ACM upload for %s", arn)

    if total_errors:
        LOGGER.warning("Completed with %d errors across %d processed certificates.", total_errors, total_processed)
        return 1

    LOGGER.info("Completed successfully. Processed %d certificates.", total_processed)
    return 0


def main() -> int:
    """Script entry point."""
    args = parse_args()
    configure_logging(args.verbose, args.log_file)
    return renew_certificates(args)


if __name__ == "__main__":
    sys.exit(main())
