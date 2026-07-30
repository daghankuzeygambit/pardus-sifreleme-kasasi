# 🔐 Pardus Şifreleme Kasası

Dosya ve klasörlerinizi güçlü, endüstri standardı şifreleme ile koruyan
açık kaynak masaüstü uygulaması.

TEKNOFEST Pardus Hata Yakalama ve Öneri Yarışması (Geliştirme Kategorisi)
kapsamında geliştirilmiştir.

## 🔒 Kullanılan Kriptografik Yöntem

- **AES-256-GCM**: Authenticated encryption — şifreleme hem verinin gizliliğini
  hem de bütünlüğünü garanti eder. Dosya değiştirilmiş veya parola yanlışsa
  çözme işlemi güvenli şekilde başarısız olur (sessizce bozuk veri üretmez).
- **PBKDF2-HMAC-SHA256, 480.000 iterasyon**: Parolanızdan şifreleme anahtarı
  türetilirken kullanılır (OWASP 2023 önerisine uygun iterasyon sayısı,
  kaba kuvvet saldırılarını ciddi şekilde yavaşlatır).
- Her şifreleme işleminde **rastgele salt ve nonce** üretilir — aynı dosyayı
  aynı parolayla iki kez şifreleseniz bile çıktı her seferinde farklıdır.

## 📋 Özellikler

- 📄 Tekli dosya şifreleme
- 📁 Klasör şifreleme (alt klasörler dahil, yapı korunur)
- 🗑️ Şifreledikten sonra orijinali **güvenli silme** seçeneği (üzerine
  rastgele veri yazıp siler)
- ❌ Yanlış parola veya bozuk dosya net şekilde tespit edilir
- 🧵 Büyük dosyalarda arayüz donmaz (arka plan thread)

## 🚀 Kurulum

```bash
git clone https://github.com/KULLANICI_ADIN/pardus-sifreleme-kasasi.git
cd pardus-sifreleme-kasasi

pip3 install -r requirements.txt --break-system-packages

python3 main.py
```

## ⚠️ Önemli Uyarı

**Parolanızı unutursanız dosyanız kimse tarafından (biz dahil) geri
getirilemez.** Bu, güvenlik açısından kasıtlı bir tasarım kararıdır — bir
"parola sıfırlama" özelliği varsa şifreleme gerçek anlamda güvenli değildir.

Ayrıca: `Güvenli Sil` özelliği SSD disklerde wear-leveling nedeniyle
%100 kurtarılamaz garantisi vermez. Klasik disklerde ve genel kullanımda
ek bir güvenlik katmanı sağlar.

## 🧩 Proje Yapısı

```
pardus-sifreleme-kasasi/
├── main.py              # Giriş noktası
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── kripto.py         # AES-256-GCM şifreleme motoru
│   └── gui.py            # PyQt6 arayüzü
└── README.md
```

## 📜 Lisans

MIT License
