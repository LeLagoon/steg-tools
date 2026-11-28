"""Run the backend locally: `python run.py` (binds to 127.0.0.1 only)."""
import os

from steglab.app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "8000")), threaded=True, debug=False)
