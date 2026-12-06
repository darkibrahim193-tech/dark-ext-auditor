"""Allow: python -m dark_ext_auditor <extension>"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
