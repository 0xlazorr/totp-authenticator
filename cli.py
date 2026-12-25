"""CLI for the TOTP Authenticator with encrypted account storage."""

import argparse
import getpass
import sys
from typing import Callable

from otp import (
    VerificationStatus,
    decode_base32,
    parse_otpauth_uri,
    totp,
    validate_totp_params,
    verify_detailed,
)
from storage import StorageError, load_store_with_params, save_store

DEFAULT_STORE = "totp_secrets.enc"


def _read_uri_value(uri_arg: str, prompt_fn: Callable[[str], str]) -> str:
    """Resolve an otpauth URI, supporting '-' to read privately from stdin or getpass."""
    if uri_arg != "-":
        return uri_arg
    if sys.stdin.isatty():
        return prompt_fn("otpauth URI: ").strip()
    return sys.stdin.readline().strip()


def main(
    argv: list[str] | None = None,
    prompt_fn: Callable[[str], str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description="TOTP Authenticator")
    parser.add_argument("--store", default=DEFAULT_STORE, help="Encrypted secret store path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("add", help="Add a TOTP account to encrypted storage")
    p_add.add_argument("name", help="Local account alias")
    p_add.add_argument("--uri", default=None, help="Optional otpauth:// URI (or '-' for stdin/prompt)")
    p_add.add_argument("--digits", type=int, default=6)
    p_add.add_argument("--period", type=int, default=30)
    p_add.add_argument("--algorithm", default="SHA1")

    p_code = sub.add_parser("code", help="Generate current TOTP code for stored account")
    p_code.add_argument("name", help="Stored account alias")

    p_ver = sub.add_parser("verify", help="Verify a TOTP code against stored account")
    p_ver.add_argument("name", help="Stored account alias")
    p_ver.add_argument("code", help="Code to verify")

    p_imp = sub.add_parser("import", help="Import an otpauth:// URI into encrypted storage")
    p_imp.add_argument("uri", help="otpauth:// URI (or '-' for stdin/prompt)")
    p_imp.add_argument("--name", default=None, help="Optional alias override")

    sub.add_parser("list", help="List stored TOTP accounts")

    args = parser.parse_args(argv)
    ask = prompt_fn if prompt_fn is not None else getpass.getpass

    try:
        if args.cmd == "add":
            if not args.name.strip():
                raise ValueError("Account alias must not be empty")
            if args.uri is None:
                validate_totp_params(args.digits, args.period, args.algorithm)

        allow_missing = args.cmd in ("add", "import")
        master = ask("Store master password: ")
        accounts, kdf_params = load_store_with_params(
            args.store, master, allow_missing=allow_missing
        )

        if args.cmd == "add":
            if args.uri is not None:
                uri_text = _read_uri_value(args.uri, ask)
                info = parse_otpauth_uri(uri_text)
            else:
                algo = validate_totp_params(args.digits, args.period, args.algorithm)
                raw_sec = ask("Base32 secret: ")
                decode_base32(raw_sec)
                info = {
                    "issuer": "",
                    "account": args.name.strip(),
                    "secret": raw_sec.strip(),
                    "algorithm": algo,
                    "digits": args.digits,
                    "period": args.period,
                }
            info["last_counter"] = None
            alias = args.name.strip()
            accounts[alias] = info
            save_store(args.store, master, accounts, params=kdf_params)
            print(f"Saved account '{alias}'.")

        elif args.cmd == "import":
            uri_text = _read_uri_value(args.uri, ask)
            info = parse_otpauth_uri(uri_text)
            if args.name is not None:
                alias = args.name.strip()
            else:
                alias = (
                    f"{info['issuer']}:{info['account']}"
                    if info["issuer"] and info["account"]
                    else (info["issuer"] or info["account"])
                ).strip()
            if not alias:
                raise ValueError(
                    "Account alias must not be empty; specify --name or include a label in URI"
                )
            info["last_counter"] = None
            accounts[alias] = info
            save_store(args.store, master, accounts, params=kdf_params)
            sec = decode_base32(info["secret"])
            code = totp(sec, period=info["period"], digits=info["digits"], algorithm=info["algorithm"])
            print(f"Imported '{alias}': {code}")

        elif args.cmd == "list":
            for alias in sorted(accounts):
                print(alias)

        elif args.cmd == "code":
            rec = accounts.get(args.name)
            if not rec:
                print(f"Account '{args.name}' not found.", file=sys.stderr)
                return 1
            sec = decode_base32(rec["secret"])
            print(totp(sec, period=rec["period"], digits=rec["digits"], algorithm=rec["algorithm"]))

        elif args.cmd == "verify":
            rec = accounts.get(args.name)
            if not rec:
                print(f"Account '{args.name}' not found.", file=sys.stderr)
                return 1
            sec = decode_base32(rec["secret"])
            result = verify_detailed(
                sec,
                args.code,
                period=rec["period"],
                digits=rec["digits"],
                algorithm=rec["algorithm"],
                last_counter=rec.get("last_counter"),
            )
            if result.status is VerificationStatus.VALID:
                rec["last_counter"] = result.counter
                save_store(args.store, master, accounts, params=kdf_params)
                print(f"VALID (counter={result.counter})")
                return 0
            if result.status is VerificationStatus.REPLAYED:
                print("INVALID (replay rejected: code already used)", file=sys.stderr)
            elif result.status is VerificationStatus.CLOCK_DRIFT:
                print(
                    f"INVALID (detected clock offset of ~{result.drift_seconds:+d}s)",
                    file=sys.stderr,
                )
            else:
                print("INVALID", file=sys.stderr)
            return 1
    except (StorageError, FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
