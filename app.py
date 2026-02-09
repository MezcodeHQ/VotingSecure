from flask import Flask, render_template, request, redirect, url_for, flash, session
from models import db, Voter, Vote, ElectionAuthority
from crypto_utils import CryptoUtils
import os
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding  # Correct import

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///voting.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

# -------------------------------
# Initialize database on startup
# -------------------------------
def initialize_database():
    with app.app_context():
        db.create_all()
        if not ElectionAuthority.query.first():
            private_key, public_key = CryptoUtils.generate_rsa_keypair()
            authority = ElectionAuthority(
                private_key_pem=CryptoUtils.serialize_private_key(private_key).decode(),
                public_key_pem=CryptoUtils.serialize_public_key(public_key).decode()
            )
            db.session.add(authority)
            db.session.commit()

initialize_database()


# -------------------------------
# ROUTES
# -------------------------------
@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        voter_id = request.form['voter_id']
        if Voter.query.filter_by(voter_id=voter_id).first():
            flash('Voter ID already registered!')
            return redirect(url_for('register'))

        private_key, public_key = CryptoUtils.generate_rsa_keypair()
        voter = Voter(
            voter_id=voter_id,
            public_key_pem=CryptoUtils.serialize_public_key(public_key).decode()
        )
        db.session.add(voter)
        db.session.commit()

        session['private_key'] = CryptoUtils.serialize_private_key(private_key).decode()
        flash('Registration successful! Your private key has been generated.')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        voter_id = request.form['voter_id']
        voter = Voter.query.filter_by(voter_id=voter_id).first()
        if not voter:
            flash('Invalid voter ID!')
            return redirect(url_for('login'))
        session['voter_id'] = voter_id
        return redirect(url_for('vote'))
    return render_template('login.html')


@app.route('/vote', methods=['GET', 'POST'])
def vote():
    if 'voter_id' not in session:
        return redirect(url_for('login'))

    voter = Voter.query.filter_by(voter_id=session['voter_id']).first()
    if voter.has_voted:
        flash('You have already cast your vote!')
        return redirect(url_for('index'))

    if request.method == 'POST':
        vote_choice = request.form['candidate']
        private_key_pem = session.get('private_key')
        if not private_key_pem:
            flash('Private key not found. Please register again.')
            return redirect(url_for('register'))

        private_key = CryptoUtils.deserialize_private_key(private_key_pem.encode())
        authority = ElectionAuthority.query.first()
        authority_public_key = authority.get_public_key()

        # Encrypt vote using AES
        aes_key = CryptoUtils.generate_aes_key()
        encrypted_vote = CryptoUtils.aes_encrypt(
            aes_key,
            json.dumps({"vote": vote_choice}).encode()
        )

        # Encrypt AES key with RSA (OAEP)
        encrypted_aes_key = authority_public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # Sign the encrypted vote
        signature = CryptoUtils.sign_data(private_key, encrypted_vote)

        vote = Vote(
            voter_id=session['voter_id'],
            encrypted_vote=encrypted_vote,
            encrypted_aes_key=encrypted_aes_key,
            signature=signature
        )
        db.session.add(vote)
        voter.has_voted = True
        db.session.commit()

        flash('Your vote has been cast successfully!')
        return redirect(url_for('index'))

    return render_template('vote.html')


@app.route('/results')
def results():
    authority = ElectionAuthority.query.first()
    private_key = authority.get_private_key()
    votes = Vote.query.all()
    results = {}

    for vote in votes:
        try:
            decrypted_vote = vote.decrypt_vote(private_key)
            candidate = decrypted_vote['vote']
            results[candidate] = results.get(candidate, 0) + 1
        except Exception as e:
            print(f"Error decrypting vote: {e}")

    return render_template('results.html', results=results)


if __name__ == '__main__':
    app.run(debug=True)
