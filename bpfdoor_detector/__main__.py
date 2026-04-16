"""Allow `python -m bpfdoor_detector` invocation."""

import sys
from .cli import main

sys.exit(main())
