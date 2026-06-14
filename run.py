import threading

from bank_app import app as bank_app
from shared.helpers import ensure_storage
from soc_app import app as soc_app


def run_bank():
    bank_app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)


def run_soc():
    soc_app.run(host="0.0.0.0", port=5001, debug=False, use_reloader=False)


if __name__ == "__main__":
    ensure_storage()
    print("SecuriBank training lab starting...")
    print("Bank: http://localhost:5000")
    print("SOC:  http://localhost:5001")

    bank_thread = threading.Thread(target=run_bank, daemon=True)
    soc_thread = threading.Thread(target=run_soc, daemon=True)
    bank_thread.start()
    soc_thread.start()
    bank_thread.join()
    soc_thread.join()
