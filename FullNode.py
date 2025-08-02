from UTXOs import UTXOs
from TXs import TXs
import os

global PATH, debug
debug = False
PATH = '/'.join(os.path.abspath(__file__).split("\\")[:-1])

def DEBUG(line):
    if not debug: return
    print(line)

if __name__ == "__main__":
    UTXO = UTXOs(debug)
    TX = TXs(UTXO, debug)
    DEBUG(f"UTXO SET : {UTXO.UTXOset}")
    DEBUG(f"Mempool : {TX.mempool}")
    
    while(1):
        query = input("\033[0mEnter Valid Query or Anything to Fetch Next TX : ")

        if query == "% snapshot transactions":
            TX.snapshot()
            continue

        elif query == "% snapshot utxoset":
            UTXO.snapshot()
            continue

        TX.fetchAndRun()
        DEBUG(f"UTXO SET : {UTXO.UTXOset}")
        DEBUG(f"Mempool : {TX.mempool}")

