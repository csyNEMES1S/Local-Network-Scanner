# DAZAL - Local Vulnerability Scanner

Kendi ağımdaki cihazlarda hangi portların açık olduğunu görmek için Python ile yazdığım küçük bir tarayıcı. Arka planda nmap kullanıyor, bulduğu portları risk seviyesine göre işaretleyip HTML rapor çıkarıyor.

Sadece tarar ve raporlar. Exploit çalıştırmaz, şifre denemez.

## Kurulum

Python 3 ve [nmap](https://nmap.org/download.html) gerekiyor. nmap'in bilgisayara ayrıca kurulması lazım, sadece pip paketi yetmiyor.

```bash
git clone https://github.com/csyNEMES1S/Local-Network-Scanner.git
cd Local-Network-Scanner/YerelAgTarayıcı
pip install -r requirements.txt
```

## Kullanım

```bash
python main.py -t 192.168.1.1
python main.py -t 192.168.1.1 -p 1-5000 -o rapor.html
```

`-t` hedef IP, `-p` port aralığı (yazmazsan 1-1000), `-o` rapor dosyasının adı.

## Risk seviyeleri

- 23 Telnet: kritik, trafik şifresiz gidiyor
- 445 SMB: yüksek
- 21 FTP ve 3389 RDP: orta

Diğer portlar düşük görünür. Seviye sadece port numarasına bakarak veriliyor, CVE kontrolü yok. Yani "kritik" yazması orada kesin açık var demek değil, bakman gerekiyor demek.

## Düzeltilen açık: raporda XSS

Eski sürümde nmap'ten gelen servis ve versiyon bilgisi HTML rapora olduğu gibi yazılıyordu. Bu bilgi karşı cihazdan geldiği için, taranan cihaz versiyon bilgisine kod koyarsa rapor açılınca tarayıcıda çalışabiliyordu. Artık rapora yazılan her şey `html.escape` ile temizleniyor. Eski sürümü kullanıyorsan güncelle.

## Yapılacaklar

- iki taramayı karşılaştırıp yeni açılan portları göstermek
- her risk için ne yapılması gerektiğini yazmak
- test eklemek

Sadece kendi ağında ya da izin aldığın sistemlerde kullan.

---

**English:** A small Python + nmap scanner I wrote to see open ports on my own network. It marks some risky ports and saves an HTML report. It does not exploit anything. Risk levels are based only on port numbers, there is no CVE check. Older versions had an XSS bug in the HTML report (service banners were not escaped), this is fixed now. Use it only on systems you own or have permission to test.
