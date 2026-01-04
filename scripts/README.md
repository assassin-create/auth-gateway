import os
import logging
import json
import pickle
from flask import Flask, request, jsonify, abort
from flask_httpauth import HTTPBasicAuth, HTTPTokenAuth
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import TimedJSONWebSignatureSerializer as Serializer

app = Flask(__name__)

# Configuration
config_file = os.environ.get('AUTH_GATEWAY_CONFIG', 'config.json')
try:
    with open(config_file, 'r') as f:
        config = json.load(f)
        app.config.update(config)
except FileNotFoundError:
    app.logger.warning(f"Config file not found: {config_file}. Using default settings.")

app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'super-secret')  # Use environment variable for production
app.config['TOKEN_EXPIRATION'] = int(os.environ.get('TOKEN_EXPIRATION', 3600)) # Token expiration time in seconds

# Authentication
basic_auth = HTTPBasicAuth()
token_auth = HTTPTokenAuth('Bearer')

# Logging
logging.basicConfig(level=logging.INFO)

# User Management (Persistent Storage)
def load_users():
    try:
        with open(app.config.get('USERS_FILE', 'users.pkl'), 'rb') as f:
            return pickle.load(f)
    except FileNotFoundError:
        return {}
    except Exception as e:
        app.logger.error(f"Error loading users: {e}")
        return {}

def save_users(users):
    try:
        with open(app.config.get('USERS_FILE', 'users.pkl'), 'wb') as f:
            pickle.dump(users, f)
    except Exception as e:
        app.logger.error(f"Error saving users: {e}")

users = load_users()

# Token Generation
def generate_token(username, expiration=None):
    s = Serializer(app.config['SECRET_KEY'], expires_in= expiration or app.config['TOKEN_EXPIRATION'])
    return s.dumps({'username': username}).decode('utf-8')

def verify_token(token):
    s = Serializer(app.config['SECRET_KEY'])
    try:
        data = s.loads(token)
        return data['username']
    except:
        return None

# Authentication Callbacks
@basic_auth.verify_password
def verify_password(username, password):
    if username in users and check_password_hash(users.get(username), password):
        return username
    return None

@token_auth.verify_token
def verify_token_auth(token):
    username = verify_token(token)
    if username:
        return username
    return None

@basic_auth.error_handler
def basic_auth_error():
    return jsonify({'error': 'Authentication required'}), 401

@token_auth.error_handler
def token_auth_error():
    return jsonify({'error': 'Invalid token'}), 401

# Routes
@app.route('/login', methods=['POST'])
@basic_auth.login_required
def login():
    username = basic_auth.current_user()
    token = generate_token(username)
    return jsonify({'token': token}), 200

@app.route('/logout', methods=['POST'])
@token_auth.login_required
def logout():
    return jsonify({'message': 'Logged out successfully'}), 200

@app.route('/register', methods=['POST'])
def register():
    username = request.json.get('username')
    password = request.json.get('password')

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400

    if username in users:
        return jsonify({'error': 'Username already exists'}), 409

    hashed_password = generate_password_hash(password)
    users[username] = hashed_password
    save_users(users)
    return jsonify({'message': 'User created successfully'}), 201

@app.route('/users', methods=['GET'])
@token_auth.login_required
def get_users():
    return jsonify(list(users.keys())), 200

@app.route('/protected', methods=['GET'])
@token_auth.login_required
def protected():
    username = token_auth.current_user()
    return jsonify({'message': f'Hello, {username}! This is a protected resource.'}), 200

# Error handling
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def internal_server_error(error):
    app.logger.error(f"Server error: {error}")
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    app.run(debug=True)