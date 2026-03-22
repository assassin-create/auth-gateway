# auth-gateway
# ==============
#
# A simple authentication gateway
# 
# Installation
# ------------
# 
# To run the application, install the required dependencies with pip:
# 
#   pip install -r requirements.txt

import os
import logging
import json
import pickle
from flask import Flask, request, jsonify
from flask_httpauth import HTTPBasicAuth
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
auth = HTTPBasicAuth()

# Configuration
# ------------
# 
# Configuration file
config_file = 'config.json'

# Load configuration
with open(config_file, 'r') as f:
    config = json.load(f)

# Load users
users = {}

try:
    with open('users.pkl', 'rb') as f:
        users = pickle.load(f)
except FileNotFoundError:
    pass

# Set up logging
logging.basicConfig(level=logging.INFO)

# Authentication
# ------------
# 
# Authentication function
@auth.verify_password
def verify_password(username, password):
    if username in users and check_password_hash(users.get(username), password):
        return True
    return False

# Login and logout routes
@app.route('/login', methods=['POST'])
def login():
    username = request.json.get('username')
    password = request.json.get('password')
    if verify_password(username, password):
        return jsonify({'token': '123456'}), 200
    return jsonify({'error': 'Invalid username or password'}), 401

@app.route('/logout', methods=['POST'])
def logout():
    return jsonify({'message': 'Logged out successfully'}), 200

# User management routes
@app.route('/register', methods=['POST'])
def register():
    username = request.json.get('username')
    password = request.json.get('password')
    hashed_password = generate_password_hash(password)
    users[username] = hashed_password
    with open('users.pkl', 'wb') as f:
        pickle.dump(users, f)
    return jsonify({'message': 'User created successfully'}), 201

@app.route('/users', methods=['GET'])
def get_users():
    return jsonify(list(users.keys())), 200

# Run the application
if __name__ == '__main__':
    app.run(debug=True)