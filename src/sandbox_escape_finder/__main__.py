"""Enable ``python -m sandbox_escape_finder`` to invoke the CLI."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
