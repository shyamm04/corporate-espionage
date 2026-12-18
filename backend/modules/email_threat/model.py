"""Neural-network email classifier (TF-IDF + handcrafted features -> MLP).
Classes: 0 = legitimate, 1 = suspicious, 2 = phishing.
NOTE: trains on a synthetic bootstrap dataset. For real accuracy, add a labelled corpus
(Enron/SpamAssassin/Nazario/PhishTank) via train(extra_csv=...)."""
import csv
import random
from pathlib import Path

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from scipy.special import softmax
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier

from .features import extract_features

LABELS = ["legitimate", "suspicious", "phishing"]
ART = Path(__file__).parent / "artifacts"
MODEL_PATH = ART / "email_model.joblib"

_BRANDS = ["PayPal", "Microsoft", "Amazon", "Apple", "Google", "Netflix", "HDFC Bank", "LinkedIn"]
_OFFICIAL = {"PayPal": "paypal.com", "Microsoft": "microsoft.com", "Amazon": "amazon.com", "Apple": "apple.com",
             "Google": "google.com", "Netflix": "netflix.com", "HDFC Bank": "hdfcbank.com", "LinkedIn": "linkedin.com"}
_NAMES = ["priya", "rahul", "anita", "john", "sara", "kiran", "vikram", "meera"]
_CO = ["acmecorp.com", "northwind.io", "contoso.com", "infratech.in"]


def _legit():
    n, co = random.choice(_NAMES), random.choice(_CO)
    body = random.choice([
        "Hi team, attaching the minutes from today's project sync. Please review the action items before Friday.",
        "Hello, the quarterly report is ready in the shared drive. Let me know if you have questions.",
        "Reminder: the team lunch is scheduled for Thursday at 1 PM. Please confirm your attendance.",
        "Hi, can we reschedule our one-on-one to Wednesday afternoon? Thanks for your flexibility.",
        "Please find the invoice for last month's services attached. Payment is due by the 30th.",
        "Sharing the draft design document for the new release. Comments are welcome in the doc.",
        "Thanks for your help with the deployment yesterday. Everything is running smoothly now.",
    ])
    subj = random.choice(["Meeting notes", "Q3 report", "Team lunch", "Re: schedule", "Invoice attached", "Design draft", "Thanks"])
    link = f" https://intranet.{co}/docs/{random.randint(100, 999)}" if random.random() < .4 else ""
    att = random.choice([[], [], ["notes.pdf"], ["report.xlsx"], ["invoice.pdf"]])
    return dict(sender=f"{n.title()} <{n}@{co}>", subject=subj, body=body + link, attachments=att, label=0)


def _suspicious():
    n = random.choice(_NAMES)
    dom = random.choice(["deals-mail.com", "promo-hub.net", "bigsavings.info", "luckydraw.top", "offers4u.xyz"])
    body = random.choice([
        "Congratulations! You are a winner of our free prize draw. Click here to claim your bonus now!",
        "Limited offer! Huge discount on all products. Buy now and save big. Click here, unsubscribe anytime.",
        "Earn money fast from home! Make money online with our simple system. Free signup today!!",
        "You have won a lottery of $1,000,000. Claim your free prize today, limited offer!",
        "Cheap deals this weekend only. Buy now at https://bit.ly/{} and get a free gift!".format(random.randint(1000, 9999)),
    ])
    link = random.choice(["", f" http://{dom}/claim?id={random.randint(1, 999)}", " https://bit.ly/3xYz" + str(random.randint(10, 99))])
    return dict(sender=f"Offers <{n}@{dom}>", subject=random.choice(["You won!", "Limited offer", "Free gift", "Earn money fast", "Big discount"]),
                body=body + link, attachments=random.choice([[], [], ["offer.pdf"]]), label=1)


def _phish():
    b = random.choice(_BRANDS)
    official = _OFFICIAL[b]
    stem = official.split(".")[0]
    fake = random.choice([f"{stem}-secure.{random.choice(['com', 'xyz', 'top'])}", f"{stem.replace('l', '1').replace('a', '4', 1)}.com",
                          f"secure-{stem}.support", f"{stem}-verify.net", f"{stem}support.click"])
    body = random.choice([
        "Your company account will be suspended. Click here immediately to verify your credentials.",
        f"Security alert: unusual sign-in detected on your {b} account. Confirm your password within 24 hours or it will be locked.",
        f"Your {b} account has been deactivated. Log in now to verify your identity and restore access urgently.",
        "Final notice: your mailbox is full and will expire. Sign in to update your credentials immediately.",
        f"Action required: {b} could not verify your payment details. Update your login information right away.",
    ])
    link = random.choice([f"https://{fake}/login/verify", f"http://{fake}/account?id={random.randint(1000, 9999)}",
                          f"http://{random.randint(11, 220)}.{random.randint(1, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}/{stem}/signin",
                          f"https://bit.ly/{random.choice('abcxyz')}{random.randint(100, 999)}"])
    kind = random.random()
    sender = (f"{b} Security <alert@{fake}>" if kind < .5 else
              f"{b} Support <{stem}.help{random.randint(1, 99)}@gmail.com>" if kind < .8 else
              f"IT Helpdesk <helpdesk@{random.choice(_CO).replace('.', '-')}-it.top>")
    att = random.choice([[], [], ["verify_account.html"], ["secure_form.html"], ["invoice.pdf.exe"], ["update.zip"]])
    return dict(sender=sender, subject=random.choice(["Action required: account suspended", "Verify your account", "Security alert", "Password expires today", "Urgent: confirm credentials"]),
                body=f"{body} {link}", attachments=att, label=2)


def make_dataset(n_per_class=500, seed=7):
    random.seed(seed)
    return [g() for g in (_legit, _suspicious, _phish) for _ in range(n_per_class)]


def _load_csv(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return [dict(sender=r.get("sender", ""), subject=r.get("subject", ""), body=r.get("body", ""),
                     attachments=[a for a in r.get("attachments", "").split(";") if a], label=int(r["label"]))
                for r in csv.DictReader(fh)]


def _matrix(samples, vec, fit=False):
    # The classifier has no employee-directory feature; skip directory I/O here.
    feats = [extract_features(s["sender"], s["subject"], s["body"], s.get("attachments"),
                              check_directory=False) for s in samples]
    text = [f["text"] + " " + s["sender"] for f, s in zip(feats, samples)]
    num = csr_matrix(np.array([f["vector"] for f in feats]))
    tf = vec.fit_transform(text) if fit else vec.transform(text)
    return hstack([tf, num]).tocsr()


def train(extra_csv=None, verbose=True):
    data = make_dataset()
    if extra_csv:
        data += _load_csv(extra_csv)
    random.Random(1).shuffle(data)
    y = np.array([d["label"] for d in data])
    tr, te, ytr, yte = train_test_split(data, y, test_size=0.2, random_state=42, stratify=y)
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=4000, sublinear_tf=True)
    Xtr = _matrix(tr, vec, fit=True)
    clf = MLPClassifier(hidden_layer_sizes=(128, 64), activation="relu", alpha=1e-4,
                        learning_rate_init=3e-3, early_stopping=False, max_iter=300, random_state=42)
    clf.fit(Xtr, ytr)
    pred = clf.predict(_matrix(te, vec))
    report = classification_report(yte, pred, target_names=LABELS)
    if verbose:
        print(report)
    ART.mkdir(exist_ok=True)
    joblib.dump({"vec": vec, "clf": clf, "report": report}, MODEL_PATH)
    return report


_bundle = None


def load():
    global _bundle
    if _bundle is None:
        if not MODEL_PATH.exists():
            print("[email_threat] No trained model found - training bootstrap model...")
            train(verbose=False)
        _bundle = joblib.load(MODEL_PATH)
    return _bundle


def predict_proba(sample: dict) -> list:
    b = load()
    clf = b["clf"]
    activation = _matrix([sample], b["vec"]).dot(clf.coefs_[0]) + clf.intercepts_[0]
    for i in range(1, len(clf.coefs_)):
        activation = np.maximum(activation, 0).dot(clf.coefs_[i]) + clf.intercepts_[i]
    return [float(p) for p in softmax(activation, axis=1)[0]]
