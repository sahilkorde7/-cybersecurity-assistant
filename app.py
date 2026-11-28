
from flask import Flask, render_template, request
from urllib.parse import urlparse
import re
import ipaddress

app = Flask(__name__)

MAX_URL_LENGTH = 2048
MAX_MESSAGE_LENGTH = 5000


# Risk Classification
def calculate_risk(score):

    if score >= 70:
        return 'High Risk', 'high'

    elif score >= 30:
        return 'Suspicious', 'medium'

    else:
        return 'No obvious warning signs', 'low'


# Home Page
@app.route('/')
def home():
    return render_template('index.html')


# Learn Cybersecurity Page
@app.route('/learn')
def learn():
    return render_template('learn.html')


# Common Cyber Threats Page
@app.route('/threats')
def threats():
    return render_template('threats.html')


# Security Tips Page
@app.route('/tips')
def tips():
    return render_template('tips.html')


# Cybersecurity Quiz Page
@app.route('/quiz')
def quiz():
    return render_template('quiz.html')


# URL Checker Page
@app.route('/url-checker', methods=['GET', 'POST'])
def url_checker():

    result = None
    url = ""

    if request.method == 'POST':

        url = request.form.get('url', '').strip()

        if not url:

            result = {
                'risk': 'Invalid Input',
                'level': 'invalid',
                'score': 0,
                'reasons': ['Please enter a URL.']
            }

        elif len(url) > MAX_URL_LENGTH:

            result = {
                'risk': 'Invalid URL',
                'level': 'invalid',
                'score': 0,
                'reasons': ['URL exceeds the maximum allowed length.']
            }

        else:

            try:

                # Add HTTPS if scheme is missing
                if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', url):

                    url = 'https://' + url

                parsed = urlparse(url)
                hostname = parsed.hostname

                if (
                    parsed.scheme not in ['http', 'https']
                    or not hostname
                    or not parsed.netloc
                    or any(char.isspace() for char in url)
                ):

                    raise ValueError("Invalid URL")

                # Validate port if supplied
                port = parsed.port

                if port is not None and not (1 <= port <= 65535):
                    raise ValueError("Invalid port")

                hostname = hostname.rstrip('.').lower()

                # Validate domain or IP address
                try:

                    ipaddress.ip_address(hostname)

                except ValueError:

                    ascii_hostname = hostname.encode('idna').decode('ascii')

                    if (
                        len(ascii_hostname) > 253
                        or not all(
                            re.fullmatch(
                                r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',
                                label
                            )
                            for label in ascii_hostname.split('.')
                        )
                    ):
                        raise ValueError("Invalid hostname")

                reasons = []
                score = 0

                # HTTPS Check
                if parsed.scheme != 'https':

                    reasons.append(
                        'Website is not using HTTPS.'
                    )
                    score += 25

                # IP Address Check
                try:

                    ipaddress.ip_address(hostname)

                    reasons.append(
                        'URL uses an IP address instead of a domain name.'
                    )
                    score += 25

                except ValueError:
                    pass

                # User information Check
                if parsed.username is not None or parsed.password is not None:

                    reasons.append(
                        'URL contains embedded user information.'
                    )
                    score += 25

                # URL Length Check
                if len(url) > 100:

                    reasons.append(
                        'URL is unusually long.'
                    )
                    score += 15

                # Suspicious Keywords
                suspicious_words = [
                    'login', 'verify', 'update',
                    'secure', 'account', 'password',
                    'banking', 'free', 'winner'
                ]

                if any(word in hostname for word in suspicious_words):

                    reasons.append(
                        'Domain contains suspicious keywords.'
                    )
                    score += 20

                # URL Shorteners
                shorteners = [
                    'bit.ly', 'tinyurl.com',
                    't.co', 'is.gd', 'cutt.ly'
                ]

                if hostname in shorteners:

                    reasons.append(
                        'URL uses a shortened link.'
                    )
                    score += 20

                score = min(score, 100)

                risk, level = calculate_risk(score)

                result = {
                    'risk': risk,
                    'level': level,
                    'score': score,
                    'reasons': reasons
                }

            except (ValueError, UnicodeError):

                result = {
                    'risk': 'Invalid URL',
                    'level': 'invalid',
                    'score': 0,
                    'reasons': [
                        'Please enter a valid HTTP or HTTPS website URL.'
                    ]
                }

    return render_template(
        'url_checker.html',
        result=result,
        url=url
    )


# Phishing Detector Page
@app.route('/phishing-detector', methods=['GET', 'POST'])
def phishing_detector():

    result = None
    message = ""

    if request.method == 'POST':

        message = request.form.get('message', '').strip()

        if not message:

            result = {
                'risk': 'Invalid Input',
                'level': 'invalid',
                'score': 0,
                'reasons': [
                    'Please enter an email or message.'
                ]
            }

        elif len(message) > MAX_MESSAGE_LENGTH:

            result = {
                'risk': 'Invalid Input',
                'level': 'invalid',
                'score': 0,
                'reasons': [
                    'Message exceeds the maximum allowed length.'
                ]
            }

        else:

            reasons = []
            text = message.lower()
            score = 0

            # Urgent Language
            urgency_words = [
                'urgent', 'immediately', 'act now',
                'account suspended', 'account blocked',
                'within 24 hours', 'limited time'
            ]

            if any(word in text for word in urgency_words):

                reasons.append(
                    'Message contains urgent or threatening language.'
                )
                score += 25

            # Sensitive Information Requests
            sensitive_words = [
                'password', 'otp', 'one time password',
                'pin number', 'bank details',
                'credit card', 'cvv', 'verify your account'
            ]

            if any(word in text for word in sensitive_words):

                reasons.append(
                    'Message may be requesting sensitive information.'
                )
                score += 30

            # Suspicious Links
            links = re.findall(
                r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
                text
            )

            if links:

                reasons.append(
                    'Message contains a link. Verify its destination before opening.'
                )
                score += 15

            # Prize and Reward Claims
            reward_words = [
                'you won', 'winner', 'claim your prize',
                'free gift', 'lottery', 'congratulations'
            ]

            if any(word in text for word in reward_words):

                reasons.append(
                    'Message contains unexpected prize or reward claims.'
                )
                score += 20

            # Payment Requests
            payment_words = [
                'send money', 'transfer money',
                'pay now', 'payment required',
                'processing fee'
            ]

            if any(word in text for word in payment_words):

                reasons.append(
                    'Message contains a payment or money transfer request.'
                )
                score += 25

            score = min(score, 100)

            risk, level = calculate_risk(score)

            result = {
                'risk': risk,
                'level': level,
                'score': score,
                'reasons': reasons
            }

    return render_template(
        'phishing_detector.html',
        result=result,
        message=message
    )


# Run Flask Application
if __name__ == '__main__':
    app.run(debug=False)
