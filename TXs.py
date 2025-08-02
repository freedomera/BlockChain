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
    
class TXs:
    def __init__(self, UTXO, debug):
        # 초기 transaction mempool 설정
        self.UTXO=UTXO
        debug = debug
        with open(PATH+"/transactions.txt", "r") as f:
            transactions = f.read().split("\n\n")
        self.mempool=[]
        for tx in transactions:
            TXID = hashes.Hash(hashes.SHA256())
            info = tx.replace("    ","").split('\n')
            Input, Index, Unlock = info[1].split(": ")[1].split(', ')
            TXID.update(Input.encode('utf-8'))
            TXID.update(Index.encode('utf-8'))
            outputs = []
            for OUTPUT in info[2:]:
                if OUTPUT == '': break
                curr = OUTPUT.split(': ')[1].split(', ')
                outputs.append(curr)
                TXID.update(curr[0].encode('utf-8'))
                TXID.update(curr[1].encode('utf-8'))
            TXID = TXID.finalize().hex()
            self.mempool.append({"TXID":TXID, "UTXO":Input, "Index":Index, 
                                 "unlockingScript":Unlock, "Outputs":outputs})
        self.Log=[]
        return

    def snapshot(self):
        # snapshot 쿼리 실행 시 출력
        for tx in self.Log:
            if tx[1]=="passed": print(f"\033[92mtransaction: {tx[0]}, validity check: passed\033[0m")
            else: print(f"\033[91mtransaction: {tx[0]}, validity check: failed\033[0m")
        return
    
    def Alert(self, tx, Error="passed"):
        # transaction의 validity 검증 결과 출력
        self.Log.append([tx['TXID'], Error])
        print("\n\033[37mtransaction:", tx['TXID'])
        print(f"\t\033[36minput\t\t{tx['UTXO']}, {tx['unlockingScript']}")
        for i,output in enumerate(tx['Outputs']):
            print(f"\t\033[34moutput:{i}\t{output[0]}, {output[1]}")
        if Error == "passed":
            print(f"\t\033[92mvalidity check: passed\033[0m\n")
            return
        print("\t\033[91mvalidity check: failed")
        print(f"\t\t\tfailed at {Error}\033[0m\n")
    
    def fetchAndRun(self):
        # mempool에서 tx하나 읽어와서 처리
        if len(self.mempool)==0: return
        tx = self.mempool[0]
        del(self.mempool[0])
        utxo = self.UTXO.fetchUTXO(tx['UTXO'], tx['Index'])

        DEBUG(f"TX : {tx}\nUTXO : {utxo}\n")
    
        if not utxo:
            self.Alert(tx, "UTXO does not exist")
            return

        if not self.checkAmount(tx, utxo): return
        if not self.checkScript(tx, utxo): return
        self.UTXO.update(tx)
        self.Alert(tx)
        return

    def checkAmount(self, tx, utxo):
        # amount 값의 validity 확인
        totalOutput = 0
        for output in tx['Outputs']:
            totalOutput+=int(output[0])

        if totalOutput>int(utxo['Amount']):
            self.Alert(tx, "Output > Input")
            return False
        return True
    
    def checkScript(self, tx, utxo):
        # locking/unlocking script 확인
        stack = []
        unlock = tx['unlockingScript'].split(' ')
        lock = utxo['lockingScript'].split(' ')

        P2SH = False
        if lock[-1] == "EQUALVERIFY":
            DEBUG("P2SH found")
            for idx in range(len(unlock)):
                testHash = hashes.Hash(hashes.SHA256())
                testHash.update(' '.join(unlock[idx:]).encode('utf-8'))
                testHash = testHash.finalize().hex()
                if testHash == lock[-2]:
                    DEBUG("P2SH matched")
                    P2SH = True
                    stack.extend(unlock[:idx])
                    stack.append(' '.join(unlock[idx:]))
                    break
        else:
            for E in unlock:
                stack.append(E)

        DEBUG(lock)
        DEBUG(stack)

        i=0
        while i<len(lock):
            E = lock[i]
            i+=1
            if E == "DUP":
                stack.append(stack[-1])

            elif E == "HASH":
                key=stack.pop()
                hashed = hashes.Hash(hashes.SHA256())
                hashed.update(key.encode('utf-8'))
                hashed = hashed.finalize().hex()
                stack.append(hashed)

            elif E == "EQUAL":
                top1 = stack.pop()
                top2 = stack.pop()
                if top1==top2: stack.append("TRUE")
                else: stack.append("FALSE")

            elif E == "EQUALVERIFY":
                top1 = stack.pop()
                top2 = stack.pop()
                if top1!=top2:
                    self.Alert(tx, "EQUALVERIFY")
                    return False
                if P2SH:
                    P2SH = False
                    redeem = stack.pop()
                    lock = redeem.split(' ')
                    i=0

            elif E == "CHECKSIG":
                public_key_hex = stack.pop()
                sig = stack.pop()
                sig = bytes.fromhex(sig)
                public_key_bytes = bytes.fromhex(public_key_hex)
                pubKey = serialization.load_der_public_key(public_key_bytes, backend=default_backend())
                try: 
                    pubKey.verify(sig, tx['TXID'].encode('utf-8'), ec.ECDSA(hashes.SHA256()))
                    stack.append("TRUE")
                except:
                    stack.append("FALSE")

            elif E == "CHECKSIGVERIFY":
                public_key_hex = stack.pop()
                sig = stack.pop()
                sig = bytes.fromhex(sig)
                public_key_bytes = bytes.fromhex(public_key_hex)
                pubKey = serialization.load_der_public_key(public_key_bytes, backend=default_backend())
                try: 
                    pubKey.verify(sig, tx['TXID'].encode('utf-8'), ec.ECDSA(hashes.SHA256()))
                except: 
                    self.Alert(tx, "CHECKSIGVERIFY")
                    return False
                
            elif E == "CHECKMULTISIG":
                M = int(stack.pop())
                pubTmp = [bytes.fromhex(l) for l in stack[-M:]]
                pubKeys = [serialization.load_der_public_key(l, backend=default_backend()) for l in pubTmp]
                stack = stack[:-M]
                N = int(stack.pop())
                signs = [bytes.fromhex(l) for l in stack]
                stack = []

                for pubKey in pubKeys:
                    for sig in signs:
                        try: 
                            pubKey.verify(sig, tx['TXID'].encode('utf-8'), ec.ECDSA(hashes.SHA256()))
                            break
                        except: continue
                    else: M-=1
                
                if M<N: stack.append("FALSE")
                else: stack.append("TRUE")

            elif E == "CHECKMULTISIGVERIFY":
                M = int(stack.pop())
                pubTmp = [bytes.fromhex(l) for l in stack[-M:]]
                pubKeys = [serialization.load_der_public_key(l, backend=default_backend()) for l in pubTmp]
                stack = stack[:-M]
                N = int(stack.pop())
                signs = [bytes.fromhex(l) for l in stack]
                stack = []

                for pubKey in pubKeys:
                    for sig in signs:
                        try: 
                            pubKey.verify(sig, tx['TXID'].encode('utf-8'), ec.ECDSA(hashes.SHA256()))
                            break
                        except: continue
                    else: M-=1
                
                if M<N:
                    self.Alert(tx, "CHECKMULTISIGVERIFY")
                    return False

            elif E == "IF":
                T = stack.pop()
                if T=='1': ifBranch = True
                else:
                    ifBranch = False
                    while lock[i-1]!='ELSE': i+=1
            elif E == "ELSE":
                if ifBranch:
                    while lock[i-1]!='ENDIF': i+=1
                else: pass
            elif E == "ENDIF": pass
            else: stack.append(E)

            DEBUG(f"Step : {i}\nlock : {lock[i:]}\nstack : {stack}\n")

        if stack[-1] == "TRUE": return True
        self.Alert(tx, "CHECKFINALRESULT")
        return False