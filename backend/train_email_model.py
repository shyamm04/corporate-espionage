"""Retrain:  python train.py            (synthetic bootstrap data)
            python train.py data.csv   (adds your CSV: sender,subject,body,attachments,label[0/1/2])"""
import sys
from modules.email_threat.model import train

train(sys.argv[1] if len(sys.argv) > 1 else None)
