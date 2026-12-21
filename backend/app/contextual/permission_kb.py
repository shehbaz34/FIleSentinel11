"""
Category-to-permission knowledge base for Context-Aware APK Threat Detection.

Sources used to build it (documented for the project report):
  * Android developer documentation — "Permissions on Android" and the
    Manifest.permission reference (protection levels: normal / dangerous /
    signature).
  * Google Play policy on "Permissions and APIs that Access Sensitive
    Information" (SMS/Call Log restricted to default handlers, accessibility,
    all-files access, QUERY_ALL_PACKAGES).
  * Typical feature requirements of each app category (e.g. a navigation
    app needs location; a calculator needs no dangerous permission).

Per category we list:
  expected    – needed for the category's core function
  justifiable – sensitive but plausibly used by some apps of this category
  suspicious  – sensitive permissions with no reasonable link to the category
Anything dangerous not listed is "Potentially unnecessary".
"""
from __future__ import annotations

# permission short name -> (group, protection level, risk weight 0..1, plain description)
PERMISSIONS: dict[str, tuple[str, str, float, str]] = {
    # SMS / phone
    "SEND_SMS": ("SMS", "dangerous", 0.9, "Send SMS messages (can cost money or spread spam)"),
    "RECEIVE_SMS": ("SMS", "dangerous", 0.85, "Read incoming SMS (can intercept OTP codes)"),
    "READ_SMS": ("SMS", "dangerous", 0.9, "Read all stored SMS messages, including OTPs"),
    "RECEIVE_MMS": ("SMS", "dangerous", 0.6, "Receive MMS messages"),
    "RECEIVE_WAP_PUSH": ("SMS", "dangerous", 0.6, "Receive WAP push messages"),
    "READ_PHONE_STATE": ("Phone", "dangerous", 0.45, "Read phone status and identity (IMEI on old Android)"),
    "READ_PHONE_NUMBERS": ("Phone", "dangerous", 0.5, "Read the device's phone number"),
    "CALL_PHONE": ("Phone", "dangerous", 0.7, "Place phone calls without user interaction"),
    "ANSWER_PHONE_CALLS": ("Phone", "dangerous", 0.6, "Answer incoming calls"),
    "READ_CALL_LOG": ("Call log", "dangerous", 0.8, "Read the call history"),
    "WRITE_CALL_LOG": ("Call log", "dangerous", 0.75, "Modify the call history"),
    "PROCESS_OUTGOING_CALLS": ("Call log", "dangerous", 0.7, "See and redirect outgoing calls"),
    # Contacts / accounts / calendar
    "READ_CONTACTS": ("Contacts", "dangerous", 0.7, "Read your contacts"),
    "WRITE_CONTACTS": ("Contacts", "dangerous", 0.6, "Modify your contacts"),
    "GET_ACCOUNTS": ("Contacts", "dangerous", 0.45, "List accounts on the device"),
    "READ_CALENDAR": ("Calendar", "dangerous", 0.45, "Read calendar events"),
    "WRITE_CALENDAR": ("Calendar", "dangerous", 0.4, "Add or change calendar events"),
    # Location
    "ACCESS_FINE_LOCATION": ("Location", "dangerous", 0.65, "Precise GPS location"),
    "ACCESS_COARSE_LOCATION": ("Location", "dangerous", 0.45, "Approximate location"),
    "ACCESS_BACKGROUND_LOCATION": ("Location", "dangerous", 0.8, "Location while the app is not in use"),
    # Camera / microphone / sensors
    "CAMERA": ("Camera", "dangerous", 0.6, "Take photos and videos"),
    "RECORD_AUDIO": ("Microphone", "dangerous", 0.75, "Record audio with the microphone"),
    "BODY_SENSORS": ("Sensors", "dangerous", 0.5, "Read body sensors such as heart rate"),
    "ACTIVITY_RECOGNITION": ("Sensors", "dangerous", 0.3, "Detect physical activity"),
    # Storage / media
    "READ_EXTERNAL_STORAGE": ("Storage", "dangerous", 0.35, "Read shared storage"),
    "WRITE_EXTERNAL_STORAGE": ("Storage", "dangerous", 0.35, "Write shared storage"),
    "READ_MEDIA_IMAGES": ("Storage", "dangerous", 0.35, "Read photos"),
    "READ_MEDIA_VIDEO": ("Storage", "dangerous", 0.35, "Read videos"),
    "READ_MEDIA_AUDIO": ("Storage", "dangerous", 0.25, "Read audio files"),
    "MANAGE_EXTERNAL_STORAGE": ("Storage", "special", 0.65, "Access all files on shared storage"),
    # Powerful special permissions often abused by banking trojans / spyware
    "BIND_ACCESSIBILITY_SERVICE": ("System", "signature", 0.95, "Observe and control the screen via accessibility"),
    "BIND_DEVICE_ADMIN": ("System", "signature", 0.9, "Device administrator (can lock/wipe, resist uninstall)"),
    "SYSTEM_ALERT_WINDOW": ("System", "special", 0.7, "Draw over other apps (used for phishing overlays)"),
    "REQUEST_INSTALL_PACKAGES": ("System", "special", 0.65, "Install other apps"),
    "QUERY_ALL_PACKAGES": ("System", "normal", 0.35, "See every installed app"),
    "BIND_NOTIFICATION_LISTENER_SERVICE": ("System", "signature", 0.8, "Read all notifications (including OTPs)"),
    "PACKAGE_USAGE_STATS": ("System", "special", 0.5, "See app usage history"),
    "WRITE_SETTINGS": ("System", "special", 0.4, "Modify system settings"),
    "READ_LOGS": ("System", "signature", 0.6, "Read system logs"),
    "BIND_VPN_SERVICE": ("Network", "signature", 0.55, "Act as a VPN and see network traffic"),
    "USE_BIOMETRIC": ("System", "normal", 0.05, "Use biometric authentication"),
    "USE_FINGERPRINT": ("System", "normal", 0.05, "Use fingerprint hardware"),
    # Normal permissions (granted automatically, low risk)
    "INTERNET": ("Network", "normal", 0.02, "Access the internet"),
    "ACCESS_NETWORK_STATE": ("Network", "normal", 0.0, "View network connections"),
    "ACCESS_WIFI_STATE": ("Network", "normal", 0.02, "View Wi-Fi connections"),
    "CHANGE_WIFI_STATE": ("Network", "normal", 0.1, "Change Wi-Fi connectivity"),
    "BLUETOOTH": ("Network", "normal", 0.05, "Use Bluetooth"),
    "BLUETOOTH_CONNECT": ("Network", "dangerous", 0.15, "Connect to paired Bluetooth devices"),
    "BLUETOOTH_SCAN": ("Network", "dangerous", 0.25, "Discover nearby Bluetooth devices (can infer location)"),
    "NFC": ("Network", "normal", 0.1, "Use NFC"),
    "VIBRATE": ("Device", "normal", 0.0, "Control vibration"),
    "WAKE_LOCK": ("Device", "normal", 0.02, "Keep the device awake"),
    "FLASHLIGHT": ("Device", "normal", 0.0, "Control the flashlight"),
    "RECEIVE_BOOT_COMPLETED": ("Device", "normal", 0.15, "Start automatically when the phone boots"),
    "FOREGROUND_SERVICE": ("Device", "normal", 0.05, "Run a foreground service"),
    "POST_NOTIFICATIONS": ("Device", "dangerous", 0.05, "Show notifications"),
    "SET_WALLPAPER": ("Device", "normal", 0.0, "Set the wallpaper"),
    "BILLING": ("Payments", "normal", 0.05, "In-app purchases (Google Play Billing)"),
}

COMMON_NORMAL = {"INTERNET", "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE", "VIBRATE", "WAKE_LOCK",
                 "FOREGROUND_SERVICE", "POST_NOTIFICATIONS", "RECEIVE_BOOT_COMPLETED", "BILLING"}

CATEGORIES: dict[str, dict] = {
    "calculator": {
        "label": "Calculator", "keywords": ["calc", "calculator", "math", "converter"],
        "expected": [], "justifiable": [],
        "suspicious": ["SEND_SMS", "RECEIVE_SMS", "READ_SMS", "READ_CONTACTS", "READ_CALL_LOG", "CALL_PHONE",
                       "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO", "CAMERA",
                       "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW",
                       "REQUEST_INSTALL_PACKAGES", "READ_PHONE_STATE", "BIND_NOTIFICATION_LISTENER_SERVICE"],
    },
    "camera": {
        "label": "Camera / photo", "keywords": ["camera", "cam", "photo", "selfie", "snap", "gallery"],
        "expected": ["CAMERA", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "WRITE_EXTERNAL_STORAGE", "READ_EXTERNAL_STORAGE"],
        "justifiable": ["RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"],
        "suspicious": ["SEND_SMS", "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "CALL_PHONE", "READ_CONTACTS",
                       "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE"],
    },
    "flashlight": {
        "label": "Flashlight / torch", "keywords": ["flashlight", "torch", "flash light", "led"],
        "expected": ["CAMERA", "FLASHLIGHT"], "justifiable": [],
        "suspicious": ["READ_CONTACTS", "SEND_SMS", "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "CALL_PHONE",
                       "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO", "GET_ACCOUNTS",
                       "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW", "READ_PHONE_STATE"],
    },
    "navigation": {
        "label": "Navigation / maps", "keywords": ["map", "maps", "navigation", "navigator", "gps", "route", "transit"],
        "expected": ["ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"],
        "justifiable": ["ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO", "BLUETOOTH_CONNECT", "READ_CONTACTS"],
        "suspicious": ["SEND_SMS", "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "BIND_DEVICE_ADMIN",
                       "BIND_ACCESSIBILITY_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE"],
    },
    "banking": {
        "label": "Banking / payments", "keywords": ["bank", "banking", "pay", "upi", "wallet", "finance", "loan", "money"],
        "expected": ["USE_BIOMETRIC", "USE_FINGERPRINT", "CAMERA"],
        "justifiable": ["READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_PHONE_STATE", "READ_PHONE_NUMBERS",
                        "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_CONTACTS"],
        "suspicious": ["BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "BIND_DEVICE_ADMIN",
                       "REQUEST_INSTALL_PACKAGES", "READ_CALL_LOG", "RECORD_AUDIO",
                       "BIND_NOTIFICATION_LISTENER_SERVICE", "ACCESS_BACKGROUND_LOCATION"],
    },
    "messaging": {
        "label": "Messaging", "keywords": ["sms", "messenger", "message", "chat", "talk", "whatsapp", "telegram"],
        "expected": ["SEND_SMS", "RECEIVE_SMS", "READ_SMS", "READ_CONTACTS", "CAMERA", "RECORD_AUDIO",
                     "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO"],
        "justifiable": ["READ_PHONE_STATE", "CALL_PHONE", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
                        "WRITE_CONTACTS", "GET_ACCOUNTS", "READ_CALL_LOG", "BIND_NOTIFICATION_LISTENER_SERVICE"],
        "suspicious": ["BIND_DEVICE_ADMIN", "BIND_ACCESSIBILITY_SERVICE", "REQUEST_INSTALL_PACKAGES",
                       "ACCESS_BACKGROUND_LOCATION"],
    },
    "shopping": {
        "label": "Shopping", "keywords": ["shop", "store", "cart", "mart", "deal", "buy", "sale"],
        "expected": [], "justifiable": ["CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
                                        "READ_MEDIA_IMAGES", "RECEIVE_SMS"],
        "suspicious": ["SEND_SMS", "READ_SMS", "READ_CALL_LOG", "CALL_PHONE", "RECORD_AUDIO", "READ_CONTACTS",
                       "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW",
                       "ACCESS_BACKGROUND_LOCATION"],
    },
    "game": {
        "label": "Game", "keywords": ["game", "games", "puzzle", "racing", "arcade", "play", "quest", "craft"],
        "expected": [], "justifiable": ["RECORD_AUDIO", "BLUETOOTH_CONNECT", "VIBRATE"],
        "suspicious": ["SEND_SMS", "READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_CALL_LOG", "CALL_PHONE",
                       "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "CAMERA", "BIND_ACCESSIBILITY_SERVICE",
                       "BIND_DEVICE_ADMIN", "REQUEST_INSTALL_PACKAGES", "READ_PHONE_STATE"],
    },
    "social": {
        "label": "Social media", "keywords": ["social", "insta", "gram", "book", "tweet", "dating", "friends", "community"],
        "expected": ["CAMERA", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "RECORD_AUDIO"],
        "justifiable": ["READ_CONTACTS", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "GET_ACCOUNTS"],
        "suspicious": ["SEND_SMS", "READ_SMS", "READ_CALL_LOG", "CALL_PHONE", "BIND_DEVICE_ADMIN",
                       "BIND_ACCESSIBILITY_SERVICE", "ACCESS_BACKGROUND_LOCATION", "REQUEST_INSTALL_PACKAGES"],
    },
    "productivity": {
        "label": "Productivity / tools", "keywords": ["note", "notes", "office", "pdf", "doc", "todo", "task",
                                                      "scanner", "reader", "editor", "calendar", "file"],
        "expected": ["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES"],
        "justifiable": ["CAMERA", "READ_CALENDAR", "WRITE_CALENDAR", "RECORD_AUDIO", "GET_ACCOUNTS",
                        "MANAGE_EXTERNAL_STORAGE"],
        "suspicious": ["SEND_SMS", "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "CALL_PHONE",
                       "ACCESS_BACKGROUND_LOCATION", "BIND_DEVICE_ADMIN", "BIND_ACCESSIBILITY_SERVICE",
                       "SYSTEM_ALERT_WINDOW"],
    },
}

CLASSIFICATIONS = ("Expected", "Sensitive", "Potentially unnecessary", "Contextually suspicious", "Unknown")
