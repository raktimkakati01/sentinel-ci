import os, pickle, hashlib, yaml, requests

AWS_KEY = "AKIAQ3EGRTFVBNHJKL12"                      # planted SEC001
GH = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"        # planted SEC003
db_password = "Zx9#kQ2mV7pL4wRt"                       # planted SEC100
SAFE = "AKIAIOSFODNN7EXAMPLE"                           # docs placeholder: must NOT flag

def lookup(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")   # SAST004
    return cur.fetchall()

def run(host):
    os.system("ping -c1 " + host)                      # SAST002

def load(blob):
    return pickle.loads(blob)                          # SAST007

def digest(p):
    return hashlib.md5(p.encode()).hexdigest()         # SAST005

def fetch(u):
    return requests.get(u, verify=False)               # SAST006

def ok_query(cur, name):
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    return cur.fetchall()

def ignored():
    return eval("1+1")  # sentinel:ignore
