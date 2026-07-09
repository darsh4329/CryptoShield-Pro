# Multi-Language support for CryptoShield Pro
from typing import Dict

TRANSLATIONS: Dict[str, Dict[str, str]] = {
    "en": {
        "dashboard": "Dashboard",
        "aes_encryption": "AES Encryption",
        "rsa_encryption": "RSA Encryption",
        "sha_hashing": "SHA Hashing",
        "digital_signatures": "Digital Signatures",
        "hybrid_encryption": "Hybrid Encryption",
        "integrity_checker": "Integrity Checker",
        "secure_vault": "Secure Vault",
        "algorithm_comparison": "Algorithm Comparison",
        "settings": "Settings",
        "about": "About",
        "status_ready": "Ready",
        "status_busy": "Processing...",
        "encrypt": "Encrypt",
        "decrypt": "Decrypt",
        "sign": "Sign",
        "verify": "Verify",
        "hash": "Hash",
        "shred": "Secure Shred",
        "benchmark": "Run Benchmark",
        "settings_saved": "Settings saved successfully.",
        "success": "Success",
        "error": "Error"
    },
    "es": {
        "dashboard": "Panel de Control",
        "aes_encryption": "Cifrado AES",
        "rsa_encryption": "Cifrado RSA",
        "sha_hashing": "Hashing SHA",
        "digital_signatures": "Firmas Digitales",
        "hybrid_encryption": "Cifrado Híbrido",
        "integrity_checker": "Verificador de Integridad",
        "secure_vault": "Bóveda Segura",
        "algorithm_comparison": "Comparar Algoritmos",
        "settings": "Configuraciones",
        "about": "Acerca de",
        "status_ready": "Listo",
        "status_busy": "Procesando...",
        "encrypt": "Cifrar",
        "decrypt": "Descifrar",
        "sign": "Firmar",
        "verify": "Verificar",
        "hash": "Calcular Hash",
        "shred": "Triturar Archivo",
        "benchmark": "Ejecutar Benchmark",
        "settings_saved": "Configuraciones guardadas con éxito.",
        "success": "Éxito",
        "error": "Error"
    },
    "fr": {
        "dashboard": "Tableau de Bord",
        "aes_encryption": "Chiffrement AES",
        "rsa_encryption": "Chiffrement RSA",
        "sha_hashing": "Hachage SHA",
        "digital_signatures": "Signatures Numériques",
        "hybrid_encryption": "Chiffrement Hybride",
        "integrity_checker": "Vérificateur d'Intégrité",
        "secure_vault": "Coffre-fort Sécurisé",
        "algorithm_comparison": "Comparaison d'Algorithmes",
        "settings": "Paramètres",
        "about": "À Propos",
        "status_ready": "Prêt",
        "status_busy": "Traitement...",
        "encrypt": "Chiffrer",
        "decrypt": "Déchiffrer",
        "sign": "Signer",
        "verify": "Vérifier",
        "hash": "Hacher",
        "shred": "Déchiqueter Fichier",
        "benchmark": "Lancer le Benchmark",
        "settings_saved": "Paramètres enregistrés avec succès.",
        "success": "Succès",
        "error": "Erreur"
    }
}

class Translator:
    def __init__(self, lang: str = "en"):
        self.lang = lang if lang in TRANSLATIONS else "en"
        
    def set_language(self, lang: str):
        if lang in TRANSLATIONS:
            self.lang = lang

    def translate(self, key: str) -> str:
        """Returns the localized string for a key, falling back to English."""
        translations = TRANSLATIONS.get(self.lang, TRANSLATIONS["en"])
        return translations.get(key, TRANSLATIONS["en"].get(key, key))

    def t(self, key: str) -> str:
        """Shorthand translation method."""
        return self.translate(key)
        
# Global translator instance
_global_translator = Translator()

def translate(key: str) -> str:
    return _global_translator.translate(key)

def set_global_language(lang: str):
    _global_translator.set_language(lang)
