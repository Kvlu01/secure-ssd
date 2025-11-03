from flask import Flask, render_template, redirect, url_for, request, session
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, Regexp
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFProtect


app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)

fname = StringField('First Name', validators=[
    DataRequired(),
    Length(min=2, max=30),
    Regexp(r'^[A-Za-z]+$', message="Only letters allowed")
])

# ------------------ DATABASE MODEL ------------------
class UserLogin(db.Model):
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    fname = db.Column(db.String(50), nullable=False)
    lname = db.Column(db.String(50), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

# ------------------ FORMS ------------------
class RegisterForm(FlaskForm):
    fname = StringField("First Name", validators=[DataRequired(), Length(min=2, max=20), Regexp("^[A-Za-z]+$", message="Only letters allowed")])
    lname = StringField("Last Name", validators=[DataRequired(), Length(min=2, max=20), Regexp("^[A-Za-z]+$", message="Only letters allowed")])
    email = StringField("Email", validators=[DataRequired(), Email()])
    username = StringField("Username", validators=[DataRequired(), Length(min=3, max=20)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=6)])
    submit = SubmitField("Register")

class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Login")

# ------------------ ROUTES ------------------
@app.route("/", methods=["GET", "POST"])
def index():
    form = RegisterForm()
    if form.validate_on_submit():
        hashed_pw = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        user = UserLogin(
            fname=form.fname.data,
            lname=form.lname.data,
            email=form.email.data,
            username=form.username.data,
            password=hashed_pw
        )
        db.session.add(user)
        db.session.commit()
        return redirect(url_for('login'))

    allpeople = UserLogin.query.all()
    return render_template("register.html", form=form, allpeople=allpeople)

@app.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    message = ""
    if form.validate_on_submit():
        user = UserLogin.query.filter_by(username=form.username.data).first()
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            session['username'] = user.username
            return redirect(url_for('index'))
        else:
            message = "Invalid username or password"
    return render_template("login.html", form=form, message=message)

@app.route("/logout")
def logout():
    session.pop('username', None)
    return redirect(url_for('login'))

# ------------------ ERROR HANDLERS ------------------
@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html"), 404

@app.errorhandler(500)
def server_error(e):
    return render_template("500.html"), 500

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
