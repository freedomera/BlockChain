from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
import os

global PATH, debug
debug = False
PATH = '/'.join(os.path.abspath(__file__).split("\\")[:-1])

def DEBUG(line):
    if not debug: return
    print(line)

class UTXOs:
    def __init__(self, debug):
        # 초기 UTXOset 설정
        debug = debug
        with open(PATH+"/UTXOes.txt", "r") as f:
            tmp = f.read().replace(":",",").replace(", ",",").split('\n')
        self.UTXOset={}
        for t in tmp:
            D = t.split(',')
            self.UTXOset[D[0]]={"previousTX":D[1], "Amount":D[2], "lockingScript":D[3]}
        return
    
    def snapshot(self):
        # snapshot 쿼리 실행 시 출력
        for i,utxo in enumerate(self.UTXOset):
            txid, index = utxo.split('_')
            print(f"utxo{i}: {txid}, {index}, {self.UTXOset[utxo]['Amount']}, "\
                    f"{self.UTXOset[utxo]['lockingScript']}")
        return
    
    def fetchUTXO(self, txid, index):
        # UXTOset에서 txid_index에 해당하는 utxo 반환
        key = txid+'_'+index
        if key not in self.UTXOset: return False
        return self.UTXOset[key]
    
    def update(self, tx):
        # 입력받은 tx의 utxo를 set에서 제거 후, output을 UTXOset에 추가
        key = tx['UTXO']+'_'+tx['Index']
        del self.UTXOset[key]

        for i in range(len(tx['Outputs'])):
            output = tx['Outputs'][i]
            key = tx['TXID']+'_'+str(i)
            self.UTXOset[key]={
                "previousTX": tx['UTXO'],
                "Amount": output[0],
                "lockingScript": output[1]
            }
        return