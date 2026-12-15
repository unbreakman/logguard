r"""Buat pengguna baru (admin atau viewer) di database LogGuard.

Jalankan dari root proyek:
    $env:PYTHONPATH = "src"
    python scripts\create_user.py <username> <admin|viewer>
Password diminta lewat prompt (tidak terlihat di layar dan tidak masuk riwayat terminal).
"""

import argparse
import getpass
import sys

from logguard.api.security import hash_password
from logguard.config import get_settings
from logguard.storage.db import init_db, make_engine, session_scope
from logguard.storage.models import ROLES, User

MIN_PASSWORD_LENGTH = 10


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("username")
    parser.add_argument("role", choices=ROLES)
    args = parser.parse_args()

    password = getpass.getpass("Password: ")
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"Password minimal {MIN_PASSWORD_LENGTH} karakter.")
        return 1
    if getpass.getpass("Ulangi password: ") != password:
        print("Password tidak sama.")
        return 1

    engine = make_engine(get_settings().database_url)
    init_db(engine)
    with session_scope(engine) as session:
        if session.query(User).filter_by(username=args.username).first():
            print(f"Username '{args.username}' sudah ada.")
            return 1
        session.add(
            User(username=args.username, password_hash=hash_password(password), role=args.role)
        )
    print(f"Pengguna '{args.username}' ({args.role}) dibuat.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
