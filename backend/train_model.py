import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from feature_extractor import extract_features

# 0 = Legitimate, 1 = Phishing (starter sample data)
LEGIT_URLS = [
    "https://www.google.com",
    "https://github.com/torvalds/linux",
    "https://www.wikipedia.org/wiki/Machine_learning",
    "https://docs.python.org/3/",
    "https://www.amazon.in",
    "https://stackoverflow.com/questions",
    "https://www.microsoft.com/en-us",
    "https://developer.mozilla.org/en-US/docs/Web",
]

PHISHING_URLS = [
    "http://192.168.1.10/login/verify-account.php",
    "http://paypal-secure-login.account-update.xyz/signin",
    "http://www.google.com@evil-login-verify.top/secure",
    "http://verify-your-bank-account-now.info/password?id=9823412",
    "http://login.secure.update.wallet-confirm.tk/confirm//redirect",
    "http://apple-id-suspended-verify-account.cc/login.html",
    "http://185.220.101.4:8080/banking/signin",
    "http://free-prize-claim-account-verify.ru/update-password",
]

X = [extract_features(u)["vector"] for u in LEGIT_URLS + PHISHING_URLS]
y = [0] * len(LEGIT_URLS) + [1] * len(PHISHING_URLS)

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(np.array(X), np.array(y))

joblib.dump(model, "model.joblib")
print("Saved model.joblib")