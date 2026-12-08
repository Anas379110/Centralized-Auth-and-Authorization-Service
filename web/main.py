"""Top-level launcher so PaaS runners that execute `uvicorn main:app` find the ASGI app."""
import os

from app.main import app  # noqa: F401

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
