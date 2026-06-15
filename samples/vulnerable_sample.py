"""
Sample vulnerable Python file for testing SecureAudit Analyzer.

This file intentionally contains security anti-patterns
for demonstration and testing purposes only.
DO NOT use this code in production.
"""

import os
import pickle
import subprocess

# Hardcoded credentials (Critical)
password = "admin123"
api_key = "sk_live_51HxYzABCDEFGHIJKLMNOP"
secret_key = "my-super-secret-key-12345"

# SQL Injection via f-string (Critical)
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

# SQL Injection via format (High)
def search_users(name):
    sql = "SELECT * FROM users WHERE name = '{}'".format(name)
    cursor.execute(sql)

# Command Injection (Critical)
def run_command(user_input):
    os.system("echo " + user_input)
    subprocess.call(user_input, shell=True)

# Dangerous eval/exec (Critical)
def process_data(data):
    result = eval(data)
    exec(data)

# Weak authentication (High/Medium)
def check_login(input_password):
    if input_password == "password123":
        return True
    import hashlib
    hashed = hashlib.md5(input_password.encode()).digest()

# Unsafe file handling (High)
def load_data(filepath):
    with open("../" + filepath, "w") as f:
        f.write("data")
    return pickle.loads(open(filepath, "rb").read())

# API key exposure (Critical)
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
google_key = "AIzaSyDaGmWKa4JsXZ-HjGw7IS8_1DKF2yAv0I"

# Missing input validation (Medium/Low)
def handle_request():
    user_id = request.args["id"]
    name = input("Enter name: ")

# JWT without verification (Critical)
import jwt
def decode_token(token):
    payload = jwt.decode(token, verify=False)
