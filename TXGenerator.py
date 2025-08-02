from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
import os, json

global Keys

def makeKeyPair(secret):
    # secret 값을 해시하여 개인 키를 생성
    secret = secret.encode('utf-8')
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(secret)
    private_key_bytes = digest.finalize()[:32]  # 첫 32바이트를 사용

    # 개인 키 생성
    private_key = ec.derive_private_key(int.from_bytes(private_key_bytes, 'big'), ec.SECP256K1(), default_backend())
    public_key = private_key.public_key()

    return {"PrivKey":private_key, "PubKey":public_key}

def keyToHex(key):
    # Key를 DER 형식으로 변환
    key_der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # 바이트 배열을 16진수 문자열로 변환
    return key_der.hex()

def PubKeyHash(key):
    # public Key 객체의 값을 SHA256 Hash 하여 반환
    key_hex = keyToHex(key)
    # SHA256 해시 함수 적용
    hashed_Key = hashes.Hash(hashes.SHA256())
    hashed_Key.update(key_hex.encode('utf-8'))
    hashed_Key = hashed_Key.finalize().hex()
    return hashed_Key

def makeSig(privKey, msg):
    # privKey 객체로 msg를 서명
    signature = privKey.sign(msg.encode('utf-8'), ec.ECDSA(hashes.SHA256()))
    return signature.hex()

def getTXID(tx):
    # UTXO, Index, Outputs 가 설정된 TX의 TXID 반환
    TXID = hashes.Hash(hashes.SHA256())
    TXID.update(tx['UTXO'].encode('utf-8'))
    TXID.update(tx['Index'].encode('utf-8'))
    for curr in tx['Outputs']:
        TXID.update(curr[0].encode('utf-8'))
        TXID.update(curr[1].encode('utf-8'))
    return TXID.finalize().hex()

def translate(term, tx=None):
    term = term.split('_')
    if term[1] == "Pub": return keyToHex(Keys[term[0]]['PubKey'])
    elif term[1] == "Hashed": return PubKeyHash(Keys[term[0]]['PubKey'])
    elif term[1] == "Sig": return  makeSig(Keys[term[0]]['PrivKey'], getTXID(tx))

def scriptHash(script):
    # script의 SHA256 해시 값 반환
    script = script.split()
    for i in range(len(script)):
        if script[i][0]=='<' and script[i][-1]=='>':
            script[i] = translate(script[i][1:-1])
    script = ' '.join(script)

    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(script.encode('utf-8'))
    return digest.finalize().hex()
        
def printTX(UTXO, INDEX, unlock, Outs):
    tx = {}
    tx['UTXO'] = UTXO
    tx['Index'] = INDEX
    tx['Outputs'] = []

    for out in Outs:
        if out is None: break
        lockingScript = out[1].split()
        for i in range(len(lockingScript)):
            if lockingScript[i][0]=='<' and lockingScript[i][-1]=='>':
                lockingScript[i] = translate(lockingScript[i][1:-1])
        out[1] = ' '.join(lockingScript)
        tx['Outputs'].append(out)

    unlockingScript = unlock.split()
    for i in range(len(unlockingScript)):
        if unlockingScript[i][0]=='<' and unlockingScript[i][-1]=='>':
            unlockingScript[i] = translate(unlockingScript[i][1:-1], tx)
    tx['unlockingScript'] = ' '.join(unlockingScript)
    
    print("tx:")
    print(f"\tinput: {tx['UTXO']}, {tx['Index']}, {tx['unlockingScript']}")
    for i,output in enumerate(tx['Outputs']):
        print(f"\toutput, {i}: {output[0]}, {output[1]}")


Users = ["Alice", "Bob", "Chloe", "Dina"]
Keys = {}
for name in Users:
    Keys[name] = makeKeyPair(name)

### Transaction Options
### <Name_Pub> <Name_Hashed> <Name_Sig>
### scriptX = getHash(scriptX)

UTXO = "e7780ef635acfcb0b389805bf8014ecbb4dcd3f2d19be1f30a845c33d4306e1e"
Index = "0"
unlock = "<Alice_Sig> <Alice_Pub>"
Outputs = [None, None, None, None, None, None]

### Outputs[N] = ["Amount", "Locking Script"]
Outputs[0] = ["100000", "DUP HASH <Alice_Hashed> EQUALVERIFY CHECKSIG"]
Outputs[1] = ["100000", "DUP HASH <Bob_Hashed> EQUALVERIFY CHECKSIG"]
Outputs[2] = ["100000", "DUP HASH <Chloe_Hashed> EQUALVERIFY CHECKSIG"]
Outputs[3] = ["100000", "DUP HASH <Dina_Hashed> EQUALVERIFY CHECKSIG"]
scriptX = scriptHash("DUP HASH <Dina_Hashed> EQUALVERIFY CHECKSIG")
Outputs[4] = ["100000", f"DUP HASH {scriptX} EQUALVERIFY"]

### End

printTX(UTXO, Index, unlock, Outputs)


