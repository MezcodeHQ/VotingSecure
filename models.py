from flask_sqlalchemy import SQLAlchemy
from crypto_utils import CryptoUtils
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding  # Correct import

db = SQLAlchemy()

class Voter(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    voter_id = db.Column(db.String(80), unique=True, nullable=False)
    public_key_pem = db.Column(db.Text, nullable=False)
    has_voted = db.Column(db.Boolean, default=False)
    
    def get_public_key(self):
        return CryptoUtils.deserialize_public_key(self.public_key_pem.encode())


class Vote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    voter_id = db.Column(db.String(80), nullable=False)
    encrypted_vote = db.Column(db.LargeBinary, nullable=False)
    encrypted_aes_key = db.Column(db.LargeBinary, nullable=False)
    signature = db.Column(db.LargeBinary, nullable=False)
    
    def decrypt_vote(self, election_private_key):
        # Decrypt AES key with RSA OAEP
        aes_key = election_private_key.decrypt(
            self.encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        decrypted_data = CryptoUtils.aes_decrypt(aes_key, self.encrypted_vote)
        return json.loads(decrypted_data.decode())


class ElectionAuthority(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    private_key_pem = db.Column(db.Text, nullable=False)
    public_key_pem = db.Column(db.Text, nullable=False)
    
    def get_private_key(self):
        return CryptoUtils.deserialize_private_key(self.private_key_pem.encode())
    
    def get_public_key(self):
        return CryptoUtils.deserialize_public_key(self.public_key_pem.encode())
