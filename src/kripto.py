# Pardus Şifreleme Kasası - Şifreleme Motoru
#
# Kullanılan yöntem:
#   - AES-256-GCM (authenticated encryption -> hem gizlilik hem bütünlük garantisi;
#     dosya değiştirilmiş ya da parola yanlışsa çözme işlemi başarısız olur)
#   - PBKDF2-HMAC-SHA256, 480.000 iterasyon ile paroladan anahtar türetme
#     (OWASP 2023 önerisine uygun iterasyon sayısı)
#   - Her şifreleme işleminde rastgele salt + nonce üretilir (aynı parola ile
#     iki kez şifrelesen bile çıktı dosyası her seferinde farklı olur)

import os
import struct
import shutil
import zipfile
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

SALT_BOYUTU = 16
NONCE_BOYUTU = 12
PBKDF2_ITERASYON = 480_000
UZANTI = ".pkasa"

TIP_DOSYA = 0
TIP_KLASOR = 1


class YanlisParolaHatasi(Exception):
    """Parola yanlış ya da dosya bozulmuş/değiştirilmiş"""
    pass


def _anahtar_uret(parola: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256 bit
        salt=salt,
        iterations=PBKDF2_ITERASYON,
    )
    return kdf.derive(parola.encode('utf-8'))


def sifrele(kaynak_yol: str, hedef_yol: str, parola: str, ilerleme_geri_cagri=None):
    """Bir dosyayı ya da klasörü şifreleyip hedef_yol'a .pkasa olarak yazar."""
    kaynak = Path(kaynak_yol)
    gecici_zip = None

    try:
        if kaynak.is_dir():
            tip = TIP_KLASOR
            isim = kaynak.name
            gecici_zip = tempfile.mktemp(suffix='.zip')
            _klasoru_ziple(kaynak, gecici_zip, ilerleme_geri_cagri)
            veri_yolu = gecici_zip
        else:
            tip = TIP_DOSYA
            isim = kaynak.name
            veri_yolu = str(kaynak)

        isim_bytes = isim.encode('utf-8')
        header = struct.pack('!BH', tip, len(isim_bytes)) + isim_bytes

        with open(veri_yolu, 'rb') as f:
            veri = f.read()

        plaintext = header + veri

        salt = os.urandom(SALT_BOYUTU)
        nonce = os.urandom(NONCE_BOYUTU)
        anahtar = _anahtar_uret(parola, salt)

        aesgcm = AESGCM(anahtar)
        sifreli = aesgcm.encrypt(nonce, plaintext, None)

        with open(hedef_yol, 'wb') as f:
            f.write(salt)
            f.write(nonce)
            f.write(sifreli)

        return True

    finally:
        if gecici_zip and os.path.exists(gecici_zip):
            os.remove(gecici_zip)


def coz(kaynak_yol: str, hedef_klasor: str, parola: str):
    """.pkasa dosyasını çözer, orijinal dosya/klasörü hedef_klasor'a geri yazar.
    Başarılı olursa (tip, geri_yuklenen_yol) döner."""
    with open(kaynak_yol, 'rb') as f:
        veri = f.read()

    salt = veri[:SALT_BOYUTU]
    nonce = veri[SALT_BOYUTU:SALT_BOYUTU + NONCE_BOYUTU]
    sifreli = veri[SALT_BOYUTU + NONCE_BOYUTU:]

    anahtar = _anahtar_uret(parola, salt)
    aesgcm = AESGCM(anahtar)

    try:
        plaintext = aesgcm.decrypt(nonce, sifreli, None)
    except InvalidTag:
        raise YanlisParolaHatasi("Parola yanlış veya dosya bozulmuş/değiştirilmiş.")

    tip, isim_uzunlugu = struct.unpack('!BH', plaintext[:3])
    isim = plaintext[3:3 + isim_uzunlugu].decode('utf-8')
    icerik = plaintext[3 + isim_uzunlugu:]

    hedef_klasor = Path(hedef_klasor)
    hedef_klasor.mkdir(parents=True, exist_ok=True)

    if tip == TIP_KLASOR:
        gecici_zip = tempfile.mktemp(suffix='.zip')
        try:
            with open(gecici_zip, 'wb') as f:
                f.write(icerik)

            cikis_klasoru = _benzersiz_yol(hedef_klasor / isim)
            with zipfile.ZipFile(gecici_zip, 'r') as z:
                z.extractall(cikis_klasoru)

            return TIP_KLASOR, str(cikis_klasoru)
        finally:
            if os.path.exists(gecici_zip):
                os.remove(gecici_zip)
    else:
        cikis_dosyasi = _benzersiz_yol(hedef_klasor / isim)
        with open(cikis_dosyasi, 'wb') as f:
            f.write(icerik)
        return TIP_DOSYA, str(cikis_dosyasi)


def _benzersiz_yol(yol: Path) -> Path:
    """Aynı isimde dosya/klasör varsa üzerine yazmadan _1, _2 ekler"""
    if not yol.exists():
        return yol
    sayac = 1
    while True:
        aday = yol.parent / f"{yol.stem}_{sayac}{yol.suffix}"
        if not aday.exists():
            return aday
        sayac += 1


def _klasoru_ziple(klasor: Path, hedef_zip: str, ilerleme_geri_cagri=None):
    with zipfile.ZipFile(hedef_zip, 'w', zipfile.ZIP_DEFLATED) as z:
        for dosya in klasor.rglob('*'):
            if dosya.is_file():
                z.write(dosya, dosya.relative_to(klasor))


def guvenli_sil(yol_str: str):
    """Dosyayı/klasörü rastgele veriyle üzerine yazıp siler.
    NOT: Modern SSD'lerde wear-leveling nedeniyle %100 kurtarılamaz garantisi
    verilemez, ama klasik disklerde ve genel kullanımda ek bir güvenlik katmanıdır."""
    yol = Path(yol_str)

    if yol.is_file():
        boyut = yol.stat().st_size
        with open(yol, 'r+b') as f:
            f.write(os.urandom(boyut))
            f.flush()
            os.fsync(f.fileno())
        yol.unlink()
    elif yol.is_dir():
        for dosya in yol.rglob('*'):
            if dosya.is_file():
                boyut = dosya.stat().st_size
                with open(dosya, 'r+b') as f:
                    f.write(os.urandom(boyut))
                    f.flush()
                    os.fsync(f.fileno())
        shutil.rmtree(yol)
