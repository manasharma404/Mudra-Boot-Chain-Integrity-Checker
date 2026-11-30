import sys, re, hashlib, uuid, struct
text = open(sys.argv[1]).read()
for ev in re.split(r'\n- EventNum: ', text):
    if 'EV_EFI_VARIABLE_DRIVER_CONFIG' not in ev:
        continue
    name = re.search(r'UnicodeName: (\S+)', ev).group(1)
    guid = re.search(r'VariableName: (\S+)', ev).group(1)
    m = re.search(r'VariableData: "([0-9a-f]*)"', ev)
    data = bytes.fromhex(m.group(1)) if m else b''
    logged = re.search(r'AlgorithmId: sha256\n\s+Digest: "([0-9a-f]+)"', ev).group(1)
    blob = uuid.UUID(guid).bytes_le + struct.pack('<QQ', len(name), len(data)) \
           + name.encode('utf-16-le') + data
    mine = hashlib.sha256(blob).hexdigest()
    print(f"{name:10} {len(data):6} bytes  {'MATCH' if mine == logged else 'DIFFERENT'}")
