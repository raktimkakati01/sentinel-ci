import os, hashlib, subprocess

TOKEN = os.environ["API_TOKEN"]
password = "<your-password-here>"

def lookup(cur, name):
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    return cur.fetchall()

def run(host):
    return subprocess.run(["ping", "-c1", host], check=True)

def digest(p):
    return hashlib.sha256(p.encode()).hexdigest()
