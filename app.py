
import os
from flask_migrate import Migrate
from flask import Flask, jsonify
from datetime import timedelta
from model import Users, TokenBlockList
from flask_mail import Mail
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager
from flask_sqlalchemy import SQLAlchemy
from dotenv import load_dotenv



db= SQLAlchemy()
mail= Mail()
jwt= JWTManager()
bcrypt= Bcrypt()
load_dotenv()




def create_app():
    app= Flask(__name__)
    


    app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URI' ,'sqlite:///./jwt_authentication.db')
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = os.getenv('TRACK_MODIFICATIONS' , 'False') in [ 'False', 'false', '0']
    app.config['MAIL_SERVER']= os.getenv('MAIL_SEVER', 'smtp.gmail.com')
    app.config['MAIL_PORT']= int(os.getenv('MAIL_PORT', '587'))
    app.config['MAIL_USE_TLS']= os.getenv('MAIL_USE_TLS', 'True') in ['True', 'true', '1']
    app.config['MAIL_USERNAME']= os.getenv('MAIL_USERNAME', 'your_email@gmail.com')
    app.config['MIAL_PASSWORD']= os.getenv('MAIL_PASSWORD', 'your_app_password')
    app.config['MAIL_DEFAULT_SENDER']= os.getenv('MAIL_DEFAULT_SENDER', 'your_email@gmail.com')
    app.config['JWT_ACCESS_TOKEN_EXPIRES']= timedelta(days= 10)
    app.config['JWT_REFRESH_TOKEN_EXPIRES']= timedelta(days= 30)
    app.config['SECRET_KEY']=  os.getenv('SECRET_KEY')
    app.config['JWT_SECRET_KEY']= os.getenv('JWT_SECRET_KEY')
   
   
   
    db.init_app(app)
    jwt.init_app(app)
    mail.init_app(app)
    bcrypt.init_app(app)
    
    
    @jwt.user_lookup_loader
    def user_lookup_callback(_jwt_header, jwt_data):
        identity= int(jwt_data['sub'])
        return Users.query.get(identity)

    @jwt.additional_claims_loader
    def user_additional_claims_callback(user_id):
        user= Users.query.get(user_id)
        return {"role": user.role}
    
    @jwt.user_identity_loader
    def user_identity_callback(user_id):
        return str(user_id)
    
    @jwt.token_in_blocklist_loader
    def token_in_blocklist_callback(jwt_header, jwt_data):
        jti= jwt_data.get('jti')
        return  TokenBlockList.query.filter_by(jti= jti).first() is not None
      
    #jwt error handlers 
    @jwt.expired_token_loader
    def expired_token_callback(jwt_header, jwt_date):
        return jsonify({"message": "token_expired"}), 401
    
    @jwt.invalid_token_loader
    def invalid_token_callback(error):
        return jsonify({"message": "invalid token"}), 401
    
    @jwt.unauthorized_loader
    def missing_token_callback(error):
        return jsonify({"message": "Unauthorization_header"}), 401
    
    from routes import create_routes
    create_routes(app, db, bcrypt, mail)
    migrate = Migrate(app, db)
    
    return app



     
    