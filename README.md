# O'zDSt 2826:2014 — R-parametrli ECDSA (PyQt5)

Ushbu loyiha O'zbekiston milliy kriptografik standarti **O'zDSt 2826:2014** ga yaqinlashtirilgan
**R-parametrli ECDSA** algoritmini PyQt5 grafik interfeysi orqali amalga oshiradi.

## 🚀 Imkoniyatlar
- R-token (simulyatsiya)
- B parametrini hisoblash
- Elliptik egri chiziqda kalitlar yaratish
- Xabarni imzolash (r, s)
- Imzoni tekshirish (verify)
- Kalitlarni JSON formatda saqlash/yuklash

## 🧮 Ishlatilgan texnologiyalar
- Python 3.10+
- PyQt5
- SHA-256
- Elliptic Curve Cryptography (secp256k1)

## 📦 O‘rnatish

```bash
git clone https://github.com/alyorbek-tukhtasinov/ozdst-2826-2014-ecdsa-pyqt.git
cd ozdst-2826-2014-ecdsa-pyqt
pip install -r requirements.txt
python main.py
