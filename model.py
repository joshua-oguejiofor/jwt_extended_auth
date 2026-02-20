from flask_login import UserMixin
from app import db
from datetime import datetime

class Users(db.Model, UserMixin):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key= True)
    username = db.Column(db.String(60), nullable= False)
    hashed_password = db.Column(db.String(120), nullable= False)
    role = db.Column(db.String, default= 'user')
    
    
class TokenBlockList(db.Model):
    __tablename__ = 'token_blocked_list'
    
    id= db.Column(db.Integer, primary_key=True)
    jti= db.Column(db.String(100), nullable= False)
    created_at= db.Column(db.DateTime, default= datetime.utcnow)
    