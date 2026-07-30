import sys
import os
from pathlib import Path

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QLineEdit, QTextEdit, QFileDialog, QMessageBox,
    QTabWidget, QProgressBar
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont

from src.kripto import sifrele, coz, guvenli_sil, YanlisParolaHatasi, UZANTI


class IsciThread(QThread):
    """Şifreleme/çözme işlemini arka planda çalıştırır (büyük dosyalarda arayüz donmasın)"""
    bitti = pyqtSignal(bool, str)  # (basarili_mi, mesaj_veya_sonuc_yolu)

    def __init__(self, islem, *args):
        super().__init__()
        self.islem = islem  # 'sifrele' ya da 'coz'
        self.args = args

    def run(self):
        try:
            if self.islem == 'sifrele':
                kaynak, hedef, parola = self.args
                sifrele(kaynak, hedef, parola)
                self.bitti.emit(True, hedef)
            else:
                kaynak, hedef_klasor, parola = self.args
                tip, yol = coz(kaynak, hedef_klasor, parola)
                self.bitti.emit(True, yol)
        except YanlisParolaHatasi as e:
            self.bitti.emit(False, str(e))
        except Exception as e:
            self.bitti.emit(False, f"Beklenmeyen hata: {e}")


class SifrelemeKasasi(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("🔐 Pardus Şifreleme Kasası")
        self.setGeometry(200, 200, 520, 480)
        self.setStyleSheet(self.stil())

        self.secili_kaynak = None
        self._thread = None

        ana_widget = QWidget()
        self.setCentralWidget(ana_widget)
        ana_layout = QVBoxLayout()

        baslik = QLabel("🔐 ŞİFRELEME KASASI")
        baslik_font = QFont()
        baslik_font.setPointSize(16)
        baslik_font.setBold(True)
        baslik.setFont(baslik_font)
        baslik.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ana_layout.addWidget(baslik)

        alt_baslik = QLabel("AES-256-GCM ile dosya ve klasör şifreleme")
        alt_baslik.setAlignment(Qt.AlignmentFlag.AlignCenter)
        alt_baslik.setStyleSheet("color: #999; font-size: 11px;")
        ana_layout.addWidget(alt_baslik)

        sekmeler = QTabWidget()
        sekmeler.addTab(self._sifrele_sekmesi(), "🔒 Şifrele")
        sekmeler.addTab(self._coz_sekmesi(), "🔓 Çöz")
        ana_layout.addWidget(sekmeler)

        self.durum_metni = QTextEdit()
        self.durum_metni.setReadOnly(True)
        self.durum_metni.setMaximumHeight(120)
        self.durum_metni.setText("Hazır. Bir dosya/klasör seçip parola girerek başlayabilirsin.")
        ana_layout.addWidget(self.durum_metni)

        self.ilerleme = QProgressBar()
        self.ilerleme.setVisible(False)
        self.ilerleme.setRange(0, 0)
        ana_layout.addWidget(self.ilerleme)

        ana_widget.setLayout(ana_layout)

    def stil(self):
        return """
        QMainWindow { background-color: #1e1e1e; }
        QLabel { color: #ffffff; }
        QLineEdit {
            background-color: #2d2d2d; color: white; border: 1px solid #444;
            border-radius: 4px; padding: 8px; font-size: 12px;
        }
        QPushButton {
            background-color: #6a1b9a; color: white; border: none;
            border-radius: 5px; font-size: 13px; font-weight: bold; padding: 10px;
        }
        QPushButton:hover { background-color: #7b1fa2; }
        QTextEdit {
            background-color: #2d2d2d; color: #ffffff; border: 1px solid #444;
            font-size: 11px;
        }
        QTabWidget::pane { border: 1px solid #444; }
        QTabBar::tab {
            background-color: #2d2d2d; color: white; padding: 8px 16px;
        }
        QTabBar::tab:selected { background-color: #6a1b9a; }
        QProgressBar { border: 1px solid #444; background-color: #2d2d2d; }
        QProgressBar::chunk { background-color: #6a1b9a; }
        """

    # ---------------- ŞİFRELE SEKMESİ ----------------
    def _sifrele_sekmesi(self):
        widget = QWidget()
        layout = QVBoxLayout()

        secim_layout = QHBoxLayout()
        dosya_sec_buton = QPushButton("📄 Dosya Seç")
        dosya_sec_buton.clicked.connect(self._sifrele_dosya_sec)
        secim_layout.addWidget(dosya_sec_buton)

        klasor_sec_buton = QPushButton("📁 Klasör Seç")
        klasor_sec_buton.clicked.connect(self._sifrele_klasor_sec)
        secim_layout.addWidget(klasor_sec_buton)
        layout.addLayout(secim_layout)

        self.sifrele_secim_etiketi = QLabel("Henüz bir şey seçilmedi")
        self.sifrele_secim_etiketi.setWordWrap(True)
        self.sifrele_secim_etiketi.setStyleSheet("color: #aaa; padding: 6px;")
        layout.addWidget(self.sifrele_secim_etiketi)

        layout.addWidget(QLabel("Parola:"))
        self.sifrele_parola1 = QLineEdit()
        self.sifrele_parola1.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.sifrele_parola1)

        layout.addWidget(QLabel("Parola (tekrar):"))
        self.sifrele_parola2 = QLineEdit()
        self.sifrele_parola2.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.sifrele_parola2)

        sifrele_buton = QPushButton("🔒 ŞİFRELE")
        sifrele_buton.clicked.connect(self._sifrelemeyi_baslat)
        layout.addWidget(sifrele_buton)

        uyari = QLabel("⚠️ Parolanı unutursan dosyanı kimse (biz dahil) geri getiremez.")
        uyari.setStyleSheet("color: #ff9800; font-size: 10px;")
        uyari.setWordWrap(True)
        layout.addWidget(uyari)

        layout.addStretch()
        widget.setLayout(layout)
        return widget

    def _sifrele_dosya_sec(self):
        yol, _ = QFileDialog.getOpenFileName(self, "Şifrelenecek dosyayı seç")
        if yol:
            self.secili_kaynak = yol
            self.sifrele_secim_etiketi.setText(f"📄 Seçilen: {yol}")

    def _sifrele_klasor_sec(self):
        yol = QFileDialog.getExistingDirectory(self, "Şifrelenecek klasörü seç")
        if yol:
            self.secili_kaynak = yol
            self.sifrele_secim_etiketi.setText(f"📁 Seçilen: {yol}")

    def _sifrelemeyi_baslat(self):
        if not self.secili_kaynak:
            QMessageBox.warning(self, "Eksik", "Önce bir dosya ya da klasör seç.")
            return

        p1 = self.sifrele_parola1.text()
        p2 = self.sifrele_parola2.text()

        if not p1:
            QMessageBox.warning(self, "Eksik", "Parola boş olamaz.")
            return
        if p1 != p2:
            QMessageBox.warning(self, "Uyuşmuyor", "Girdiğin iki parola aynı değil.")
            return
        if len(p1) < 6:
            cevap = QMessageBox.question(
                self, "Zayıf Parola",
                "Parolan çok kısa (6 karakterden az). Yine de devam edilsin mi?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if cevap != QMessageBox.StandardButton.Yes:
                return

        kaynak = Path(self.secili_kaynak)
        hedef = str(kaynak.parent / (kaynak.name + UZANTI))

        self._is_baslat("sifrele", kaynak_str=str(kaynak), hedef=hedef, parola=p1)

    def _is_baslat(self, islem, **kw):
        self.ilerleme.setVisible(True)
        self.durum_metni.setText("⏳ İşleniyor, lütfen bekle...")

        if islem == "sifrele":
            self._thread = IsciThread("sifrele", kw['kaynak_str'], kw['hedef'], kw['parola'])
            self._thread.bitti.connect(lambda ok, mesaj: self._sifreleme_bitti(ok, mesaj, kw['kaynak_str']))
        else:
            self._thread = IsciThread("coz", kw['kaynak_str'], kw['hedef_klasor'], kw['parola'])
            self._thread.bitti.connect(self._cozme_bitti)

        self._thread.start()

    def _sifreleme_bitti(self, basarili, sonuc, kaynak_str):
        self.ilerleme.setVisible(False)
        if not basarili:
            self.durum_metni.setText(f"❌ Hata: {sonuc}")
            return

        self.durum_metni.setText(f"✅ Şifrelendi: {sonuc}")
        self.sifrele_parola1.clear()
        self.sifrele_parola2.clear()

        cevap = QMessageBox.question(
            self, "Orijinali sil?",
            f"Şifreleme tamamlandı:\n{sonuc}\n\n"
            f"Orijinal dosya/klasör güvenli şekilde silinsin mi?\n"
            f"(Üzerine rastgele veri yazılıp silinir, geri getirilemez)",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if cevap == QMessageBox.StandardButton.Yes:
            try:
                guvenli_sil(kaynak_str)
                self.durum_metni.append("🗑️ Orijinal güvenli şekilde silindi.")
            except Exception as e:
                self.durum_metni.append(f"⚠️ Orijinal silinemedi: {e}")

        self.secili_kaynak = None
        self.sifrele_secim_etiketi.setText("Henüz bir şey seçilmedi")

    # ---------------- ÇÖZ SEKMESİ ----------------
    def _coz_sekmesi(self):
        widget = QWidget()
        layout = QVBoxLayout()

        dosya_sec_buton = QPushButton(f"🔐 {UZANTI} Dosyası Seç")
        dosya_sec_buton.clicked.connect(self._coz_dosya_sec)
        layout.addWidget(dosya_sec_buton)

        self.coz_secim_etiketi = QLabel("Henüz bir dosya seçilmedi")
        self.coz_secim_etiketi.setWordWrap(True)
        self.coz_secim_etiketi.setStyleSheet("color: #aaa; padding: 6px;")
        layout.addWidget(self.coz_secim_etiketi)

        layout.addWidget(QLabel("Parola:"))
        self.coz_parola = QLineEdit()
        self.coz_parola.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.coz_parola)

        coz_buton = QPushButton("🔓 ÇÖZ")
        coz_buton.clicked.connect(self._cozmeyi_baslat)
        layout.addWidget(coz_buton)

        layout.addStretch()
        widget.setLayout(layout)
        return widget

    def _coz_dosya_sec(self):
        yol, _ = QFileDialog.getOpenFileName(
            self, f"{UZANTI} dosyası seç", filter=f"Şifreli dosyalar (*{UZANTI})"
        )
        if yol:
            self.secili_coz_kaynak = yol
            self.coz_secim_etiketi.setText(f"🔐 Seçilen: {yol}")

    def _cozmeyi_baslat(self):
        if not getattr(self, 'secili_coz_kaynak', None):
            QMessageBox.warning(self, "Eksik", "Önce bir .pkasa dosyası seç.")
            return

        parola = self.coz_parola.text()
        if not parola:
            QMessageBox.warning(self, "Eksik", "Parola boş olamaz.")
            return

        hedef_klasor = str(Path(self.secili_coz_kaynak).parent)
        self._is_baslat("coz", kaynak_str=self.secili_coz_kaynak, hedef_klasor=hedef_klasor, parola=parola)

    def _cozme_bitti(self, basarili, sonuc):
        self.ilerleme.setVisible(False)
        self.coz_parola.clear()

        if not basarili:
            self.durum_metni.setText(f"❌ {sonuc}")
            QMessageBox.critical(self, "Başarısız", sonuc)
            return

        self.durum_metni.setText(f"✅ Çözüldü: {sonuc}")


def main():
    app = QApplication(sys.argv)
    pencere = SifrelemeKasasi()
    pencere.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
