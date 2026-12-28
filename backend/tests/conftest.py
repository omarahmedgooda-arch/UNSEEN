import os
import sys
import tempfile
from pathlib import Path

# Fresh database for every test run (never touches the real data folder).
os.environ["UNSEEN_DATA_DIR"] = tempfile.mkdtemp(prefix="unseen_test_")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
