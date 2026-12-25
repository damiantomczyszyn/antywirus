"""Started by :mod:`aegis.core.helpers`, as a file, so that a list of processes tells what it is.

It is run with ``-I``: whatever happens to lie in the current folder must not be imported.
That is why it has to say itself where the package is.
"""

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from aegis.core.helpers import main

    main()
