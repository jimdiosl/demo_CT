from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

SLUGS = [
    'bruteforce', 'reverse-shell-url', 'crypto-stego', 'osint', 'insecure-login',
    'xss-reflected', 'sql-injection', 'race-condition', 'file-upload-bypass', 'idor',
    'csrf', 'command-injection', 'ssrf', 'logic-2fa-bypass', 'jwt-none'
]


def main() -> None:
    target = Path(os.getenv('CTF_FLAGS_FILE', Path(__file__).resolve().parents[1] / 'app' / 'private' / 'flags.json'))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        print(f'[flags] Existe {target}. No se sobrescribe.')
        return
    flags = {
        slug: f"flag{{fh2026_{slug.replace('-', '_')}_{secrets.token_hex(4)}}}"
        for slug in SLUGS
    }
    target.write_text(json.dumps(flags, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    target.chmod(0o600)
    print(f'[flags] Archivo privado generado: {target}')


if __name__ == '__main__':
    main()
