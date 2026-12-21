# Text datasets

## SMS Spam Collection (downloaded)
- `sms_spam/SMSSpamCollection`: 5,574 English SMS (ham/spam), UCI ML Repository, **CC BY 4.0**.
- Almeida, T.A., Gómez Hidalgo, J.M., Yamakami, A. "Contributions to the Study of SMS Spam Filtering: New Collection and Results", ACM DocEng 2011.

## Multilingual / phishing data (optional, add your own)
Put CSV files in `multilingual/` with columns `text,label,language`:
- `label`: `scam`/`spam`/`1` or `ham`/`legit`/`0`
- `language`: `en`, `ml` (Malayalam), `hi` (Hindi) or `manglish`

Each language is evaluated separately. A language is used by the ML model only if its held-out test split has at least 30 messages from both classes; otherwise it relies on rule-based indicators and the UI says so.

Retrain: `.venv\Scripts\python machine_learning\text\train_text.py`
