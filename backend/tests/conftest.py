import sys

# Workaround for Windows Application Control blocking ujson's compiled DLL:
# FastAPI's responses.py catches ImportError/ModuleNotFoundError and falls back to stdlib json.
sys.modules["ujson"] = None  # type: ignore[assignment]
