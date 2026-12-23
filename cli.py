"""CLI for the TOTP Authenticator with encrypted account storage."""

import argparse
import getpass
import sys

from otp import decode_base32, detect_clock_drift, parse_otpauth_uri, totp, verify
from storage import StorageError, load_store, save_store

DEFAULT_STORE = "totp_secrets.enc"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TOTP Authenticator")
    parser.add_argument("--store", default=DEFAULT_STORE, help="Encrypted secret store path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("add", help="Add a TOTP account to encrypted storage")
    p_add.add_argument("name", help="Local account alias")
    p_add.add_argument("--uri", default=None, help="Optional otpauth:// URI")
    p_add.add_argument("--digits", type=int, default=6)
    p_add.add_argument("--period", type=int, default=30)
    p_add.add_argument("--algorithm", default="SHA1")

    p_code = sub.add_parser("code", help="Generate current TOTP code for stored account")
    p_code.add_argument("name", help="Stored account alias")

    p_ver = sub.add_parser("verify", help="Verify a TOTP code against stored account")
    p_ver.add_argument("name", help="Stored account alias")
    p_ver.add_argument("code", help="Code to verify")

    p_imp = sub.add_parser("import", help="Import an otpauth:// URI into encrypted storage")
    p_imp.add_argument("uri")
    p_imp.add_argument("--name", default=None, help="Optional alias override")

    sub.add_parser("list", help="List stored TOTP accounts")

    args = parser.parse_args(argv)
    master = getpass.getpass("Store master password: ")

    try:
        accounts = load_store(args.store, master)

        if args.cmd == "add":
            if args.uri:
                info = parse_otpauth_uri(args.uri)
            else:
                raw_sec = getpass.getpass("Base32 secret: ")
                decode_base32(raw_sec)
                info = {
                    "issuer": "",
                    "account": args.name,
                    "secret": raw_sec,
                    "algorithm": args.algorithm.upper(),
                    "digits": args.digits,
                    "period": args.period,
                }
            info["last_counter"] = None
            accounts[args.name] = info
            save_store(args.store, master, accounts)
            print(f"Saved account '{args.name}'.")

        elif args.cmd == "import":
            info = parse_otpauth_uri(args.uri)
            alias = args.name or (f"{info['issuer']}:{info['account']}" if info["issuer"] else info["account"])
            info["last_counter"] = None
            accounts[alias] = info
            save_store(args.store, master, accounts)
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
            ok, counter = verify(
                sec,
                args.code,
                period=rec["period"],
                digits=rec["digits"],
                algorithm=rec["algorithm"],
                last_counter=rec.get("last_counter"),
            )
            if ok:
                rec["last_counter"] = counter
                save_store(args.store, master, accounts)
                print(f"VALID (counter={counter})")
                return 0
            drift = detect_clock_drift(
                sec,
                args.code,
                period=rec["period"],
                digits=rec["digits"],
                algorithm=rec["algorithm"],
            )
            if drift is not None:
                print(f"INVALID (detected clock offset of ~{drift:+d}s)", file=sys.stderr)
            else:
                print("INVALID", file=sys.stderr)
            return 1
    except (StorageError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
