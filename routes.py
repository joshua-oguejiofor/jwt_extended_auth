
from model import Users, TokenBlockList
from datetime import timedelta
from flask_mail import Message
from flask import request, jsonify
from flask_jwt_extended import (create_access_token, create_refresh_token, 
                                get_jwt, get_jwt_identity, 
                                jwt_required, decode_token)



def create_routes(app, db, bcrypt, mail):
    
    @app.route('/signup', methods=['POST'])
    def signup():
       
            data= request.json
            email= data.get("email", "").strip().lower()
            password= data.get("password", "").strip()
            
            if not email or not password :
                return jsonify({"message": "Email or password cannot be empty"}), 400
            
            if len(password) < 6:
                return jsonify({"message":" Password must not be less than 6"}), 400
            
            if '@' not in email:
                return jsonify({"message":" Please add a valid email"}), 400
            
            if Users.query.filter_by(email= email).first():
                return jsonify({"message": "This email has been registered"}), 403
                
            hashed_password= bcrypt.generate_password_hash(password).decode('utf-8')
            
            user= Users( email= email, hashed_password= hashed_password)
            db.session.add(user)
            db.session.commit()
            
            verify_token= create_access_token(
                identity= user.id,
                additional_claims= {"token_type":"email_verify"},
                expires_delta= timedelta(minutes= 30))
        
            verification_link= f"http://127.0.0.1:5000/verify-email/{verify_token}"  # this will be changes to domain name during production
            
            msg= Message(
                subject= 'Email verification',
                recipients= [email],
                html= f'''
                
                Hello, <br/>

                Click the link to verfy your email. <br/>
                <a href="{verification_link}">Click Here</a>
                
                <br/><br/>
                
                please ignore if you did not request for this mail
                '''
            )
            mail.send(msg)
            return jsonify({"message":" Check your email for verfication code"}), 200
        

    @app.route('/verify-email/<token>', methods=['POST'])
    def verification(token):
     
            
            if not token:
                return jsonify({"message": "Token not found"}), 404
            try:
                decoded= decode_token(token)
                if decoded.get('token_type') != "email_verify":
                    return jsonify({"message":"Invalid or missing token "}), 400
            
                user_id= decoded.get('sub')
            
            except Exception:
                db.session.rollback()
                return jsonify({"message":"Invalid or expired token"}), 400
        
            user= Users.query.get(user_id)
            
            if not user:
                return jsonify({ "message":"User not found"}), 404
            
            if user.email_verified:
                return jsonify({"message":"Email already verified"}), 403
            
            user.email_verified= True
            db.session.commit()
            return jsonify({"message":"Email verification successfull"}), 200   
        
            

    @app.route('/login', methods=['POST'])
    def login():
        
            data= request.json
            
            email= data.get("email", "").strip().lower()
            password= data.get("password", "").strip()
            
            user= Users.query.filter_by(email= email).first()
            
            if not user or not bcrypt.check_password_hash(user.hashed_password, password): 
                return jsonify({"message": "Wrong user name or password"}), 401
            
            if user.email_verified == False:
                return jsonify({"message":"Please verify your email "}), 401
            
            access_token= create_access_token(identity= user.id)
            refresh_token= create_refresh_token(identity= user.id)
        
            return jsonify({"Token": {
                "access token": access_token,
                "refersh token": refresh_token
            }}), 200
        
        
    
    @app.route('/forget_password', methods=['POST'])
    @jwt_required(optional= True)
    def forget_password():
      
            email= request.json.get("email", "").lower().strip()
            
            user= Users.query.filter_by(email= email).first()
            
            if not user:
                return jsonify({"message":"User not found"}), 404
            
            reset_password_token= create_access_token(
                identity= user.id,
                additional_claims= {"token_type":"password_reset"},
                expires_delta= timedelta(minutes= 30))
            
            verification_link= f"http://127.0.0.1:5000/password_reset/{reset_password_token}" # this will be changes to domain name during production
            
            msg= Message(
                subject= 'Password reset',
                recipients= [user.email],
                html= f'''
                Hello, <br/>

                Click the link below to verfy your email and reset your password: <br/>
                <a href="{reset_password_token}">Click here to verify email</a>
                
                <br/> <br/>
                please ignore if you did not request for this mail
            #     '''
            )
            mail.send(msg)
       
   
    @app.route('/password_reset', methods=['PATCH'])
    @jwt_required(optional= True)
    def reset_password():
        
            token= request.json.get("token")
            decode= decode_token(token)
            
            if not token or decode.get("token_type") != "password_reset":
                return jsonify({"message":"Invalid or missing token "}), 400
            
            new_password= request.json.get("password", "").strip()
            
            if not new_password:
                return jsonify({"message": "Please add a new password"}), 400
            
            if len(new_password) < 6:
                return jsonify({"message":"Password must not be less than 6 "}), 403
            
            try:
                decoded= decode_token(token)
                user_id= decoded.get('sub')
            
            except Exception:
                db.session.rollback()
                return jsonify({"message":"Invalid or expired token"}), 400
        
            user= Users.query.get(user_id)
            
            if not user:
                return jsonify({ "message":"User not found"}), 404
        
            user.hashed_password= bcrypt.generate_password_hash(new_password).decode('utf-8')
            db.session.commit()
            return jsonify({"message":"Password reset successfully"}), 200
    
    
    
    
    @app.route('/refersh_token', methods=['POST'])
    @jwt_required(refresh=True)
    def refresh_token():
        identity= get_jwt_identity()
        
        new_access_token= create_access_token(identity= identity)
        return jsonify({"access token": new_access_token})
        
   
   
    @app.route('/logout', methods=['POST'])
    @jwt_required()
    def logout():
        identity= get_jwt()
        
        jti= identity.get('jti')
        
        revoke_token= TokenBlockList(jti= jti)
        
        db.session.add(revoke_token)
        db.session.commit()
        return jsonify({"message": "Logout successfull"}), 200

 
    @app.route('/revoke_token', methods=['POST'])
    @jwt_required(refresh= True)
    def revoke_refresh_token():
        identity= get_jwt()
        
        jti= identity.get('jti')
        type= identity.get('type')
        
        revoke_token= TokenBlockList(jti= jti)
        
        db.session.add(revoke_token)
        db.session.commit()
        return jsonify({"message":f"{type} token revoked"}), 200

