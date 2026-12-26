# 🛡️ SMS Security

Tek dosya Python implementasyonu ile **çok katmanlı SMS güvenilirlik ve oltalama (smishing) analiz aracı**. Gelen mesajları dil normalizasyonu, URL istihbaratı, gönderen kimliği ve sosyal mühendislik kurallarıyla tarayarak 0–100 arası risk skoru ve açıklanabilir güvenlik raporu üretir.

---

## ✨ Özellikler

* **Metin ve Dil Normalizasyonu:** Homoglyph (Kiril/Yunan vb. benzer karakterler), zero-width (görünmez karakter) ve leetspeak (`H3s4b1n1z` vb.) gizleme tekniklerini tespit edip temizler.
* **URL ve Domain İstihbaratı:** Kısaltılmış linkleri (`bit.ly`, `tinyurl` vb.) çözer; IP tabanlı adresleri, punycode (`xn--`), şüpheli uzantıları (`.xyz`, `.top` vb.) ve Levenshtein mesafesiyle marka taklitlerini (typosquatting) yakalar.
* **Gönderen (Sender ID) Analizi:** Alfa-nümerik gönderenleri doğrulanmış marka listesiyle karşılaştırır ve marka adı içeren numara bazlı sahtecilikleri işaretler.
* **Sosyal Mühendislik Kural Motoru:** Aciliyet, hesap bloke tehdidi, OTP/2FA talebi, sahte kargo ücreti, ödül/çekiliş ve kripto/ödeme tuzaklarını analiz eder.
* **Güvenlik ve Performans:** SQLite tabanlı 24 saatlik önbellekleme (cache), SSRF koruması ve alan adı bazlı hız sınırlama (rate limiting) içerir.
* **Sıfır Harici Bağımlılık:** Yalnızca Python standart kütüphanesi ile çalışır.

---

## 🚀 Kurulum

Harici bir paket kurulumu gerektirmez (Python 3.8+ önerilir):

```bash
git clone https://github.com
cd REPO_ADIN
```

---

## 💻 Kullanım

### Komut Satırı (CLI)

**Tekil SMS analizi:**
```bash
python sms_security.py --text "Kargonuz teslim edilemedi. 4.90 TL odeme icin: http://bit.ly" --sender "+905321234567"
```

**Çevrimdışı mod (ağ isteği atmadan analiz):**
```bash
python sms_security.py --text "SMS metni" --offline
```

**JSON girdisi ile analiz:**
```bash
python sms_security.py --json '{"sender":"ZIRAAT","text":"Hesabiniz bloke edildi..."}'
```

**Dahili 10 senaryoluk test paketini çalıştırma:**
```bash
python sms_security.py --test
```

### Python Kütüphanesi Olarak

```python
from sms_security import analyze_sms, SmsInput

sms = SmsInput(
    sender="+905551112233",
    text="Hesabınız askıya alınmak üzeredir. Doğrulayın: https://ziraat-giris.xyz"
)

report = analyze_sms(sms, offline=False)

print(f"Risk Skoru: {report.risk_score}/100 ({report.level})")
print(f"Önerilen Aksiyon: {report.recommended_action}")
for reason in report.explanations:
    print("-", reason)
```

---

## 📊 Risk Seviyeleri

| Skor Aralığı | Seviye | Açıklama |
| :--- | :--- | :--- |
| **0 – 29** | `SAFE` | Güvenli veya allowlist ile eşleşen bildirim. |
| **30 – 54** | `SUSPICIOUS` | Şüpheli sinyaller içeriyor, doğrulama gerektirir. |
| **55 – 79** | `PHISHING` | Yüksek oltalama ihtimali. |
| **80 – 100** | `CRITICAL` | Kritik tehdit; linklere tıklanmamalı ve silinmeli. |
