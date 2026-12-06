import os
import tempfile

# Must be set before the app package is imported.
os.environ["CONNECT_DATA_DIR"] = tempfile.mkdtemp(prefix="connect-test-")
os.environ["CONNECT_ENV"] = "development"
