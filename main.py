from PyQt5 import QtWidgets, QtCore, QtGui
import sys, os
import secrets
import hashlib
import json
from dataclasses import dataclass
from typing import Optional, Tuple

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and PyInstaller exe """
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

def inv_mod(a: int, m: int) -> int:
    a = a % m
    try:
        return pow(a, -1, m)
    except ValueError:
        raise ZeroDivisionError(f"No modular inverse for {a} mod {m}")

@dataclass
class Curve:
    p: int
    a: int
    b: int
    Gx: int
    Gy: int
    q: int

    def is_on_curve(self, P: Tuple[int, int]) -> bool:
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

def point_add(P: Optional[Tuple[int,int]], Q: Optional[Tuple[int,int]], curve: Curve) -> Optional[Tuple[int,int]]:
    if P is None: return Q
    if Q is None: return P
    x1,y1 = P
    x2,y2 = Q
    p = curve.p
    if x1==x2 and (y1+y2)%p==0: return None
    if P==Q:
        if y1%p==0: return None
        lam = (3*x1*x1+curve.a)*inv_mod(2*y1%p,p)%p
    else:
        dx=(x2-x1)%p
        if dx==0: return None
        lam=((y2-y1)%p)*inv_mod(dx,p)%p
    x3=(lam*lam-x1-x2)%p
    y3=(lam*(x1-x3)-y1)%p
    return (x3,y3)

def scalar_mult(k:int, P: Optional[Tuple[int,int]], curve: Curve) -> Optional[Tuple[int,int]]:
    if P is None or k%curve.q==0: return None
    if k<0:
        return scalar_mult(-k,(P[0],(-P[1])%curve.p),curve)
    result=None
    addend=P
    while k:
        if k&1:
            result=point_add(result,addend,curve)
        addend=point_add(addend,addend,curve)
        k>>=1
    return result

def default_curve():
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    a = 0
    b = 7
    Gx = 55066263022277343669578718895168534326250603453777594175500187360389116729240
    Gy = 32670510020758816978083085130507043184471273380659243275938904335757337482424
    q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    return Curve(p=p,a=a,b=b,Gx=Gx,Gy=Gy,q=q)

def int_to_bytes_be(x:int)->bytes:
    if x is None: return b''
    if x==0: return b'\x00'
    length=(x.bit_length()+7)//8
    return x.to_bytes(length,'big')

def hash_message_sha256(message:bytes,R:int,a:int,B:int)->int:
    h=hashlib.sha256()
    h.update(message if message else b'')
    h.update(int_to_bytes_be(R))
    h.update(int_to_bytes_be(a))
    h.update(int_to_bytes_be(B))
    return int.from_bytes(h.digest(),'big')

def compute_B_from_R(a:int,b:int,R:int,p:int)->int:
    invR=inv_mod(R,p)
    return ((a+b)%p)*invR%p

def generate_keypair(curve: Curve, R: Optional[int]=None) -> Tuple[int,Tuple[int,int],int]:
    d = secrets.randbelow(curve.q-1)+1
    Q = scalar_mult(d,(curve.Gx,curve.Gy),curve)
    return d,Q,curve.q

def sign_message(curve:Curve,message:bytes,d:int,R:int,a:int,B:int)->Tuple[int,int]:
    h = hash_message_sha256(message,R,a,B)
    z = h % curve.q
    while True:
        k = secrets.randbelow(curve.q-1)+1
        P = scalar_mult(k,(curve.Gx,curve.Gy),curve)
        if P is None: continue
        r = P[0]%curve.q
        if r==0: continue
        try:
            kinv=inv_mod(k,curve.q)
        except ZeroDivisionError:
            continue
        s=(kinv*(z+r*d))%curve.q
        if s==0: continue
        return r,s

def verify_signature(curve:Curve,message:bytes,r:int,s:int,Q:Tuple[int,int],R:int,a:int,B:int)->bool:
    if not(1<=r<curve.q and 1<=s<curve.q): return False
    if not curve.is_on_curve(Q): return False
    h=hash_message_sha256(message,R,a,B)
    z=h%curve.q
    try:
        w=inv_mod(s,curve.q)
    except ZeroDivisionError:
        return False
    u1=(z*w)%curve.q
    u2=(r*w)%curve.q
    P=point_add(scalar_mult(u1,(curve.Gx,curve.Gy),curve),scalar_mult(u2,Q,curve),curve)
    if P is None: return False
    return (P[0]%curve.q)==r

class MainWindow(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Alyorbek Tukhtasinov - O'zDSt 2826:2014")
        self.resize(1000,720)
        self.curve=default_curve()
        self.R_token:Optional[int]=None
        self.B_param:Optional[int]=None
        self.a_param=self.curve.a
        self.private_d:Optional[int]=None
        self.public_Q:Optional[Tuple[int,int]]=None

        central=QtWidgets.QWidget()
        self.setCentralWidget(central)
        layout=QtWidgets.QVBoxLayout(central)

        header_hbox=QtWidgets.QHBoxLayout()
        layout.addLayout(header_hbox)
        header=QtWidgets.QLabel("O'zDSt 2826:2014 — R-parametrli ECDSA (jamoaviy topshiriq)")
        header.setFont(QtGui.QFont('Segoe UI',14,QtGui.QFont.Bold))
        header_hbox.addWidget(header)

        images_box=QtWidgets.QHBoxLayout()
        header_hbox.addLayout(images_box)
        for img_name in ('q.png','a.png'):
            lbl=QtWidgets.QLabel()
            lbl.setFixedSize(120,80)
            pix=QtGui.QPixmap(resource_path(img_name))
            if not pix.isNull():
                lbl.setPixmap(pix.scaled(lbl.size(),QtCore.Qt.KeepAspectRatio,QtCore.Qt.SmoothTransformation))
            images_box.addWidget(lbl)

        tabs=QtWidgets.QTabWidget()
        layout.addWidget(tabs)

        tab1=QtWidgets.QWidget()
        t1lay=QtWidgets.QFormLayout(tab1)
        self.R_display=QtWidgets.QLineEdit()
        self.R_display.setReadOnly(True)
        btn_gen_R=QtWidgets.QPushButton("Token (R) yaratish (simulyatsiya)")
        btn_gen_R.clicked.connect(self.generate_R)
        t1lay.addRow(btn_gen_R,self.R_display)

        self.input_R=QtWidgets.QLineEdit()
        t1lay.addRow(QtWidgets.QLabel("Agar token faylidan R o'qilsa, shu yerga joylashtiring (0x... yoki dec):"),self.input_R)
        btn_load_R=QtWidgets.QPushButton("R ni qo'lda yuklash")
        btn_load_R.clicked.connect(self.load_R_manual)
        t1lay.addRow(btn_load_R)

        self.edit_a=QtWidgets.QLineEdit(hex(self.curve.a))
        self.edit_b=QtWidgets.QLineEdit(hex(self.curve.b))
        t1lay.addRow('a (hex yoki dec):',self.edit_a)
        t1lay.addRow('b (hex yoki dec):',self.edit_b)

        btn_compute_B=QtWidgets.QPushButton('B ni hisoblash: B = (a+b) * R^-1 mod p')
        btn_compute_B.clicked.connect(self.compute_B_action)
        self.edit_B=QtWidgets.QLineEdit()
        self.edit_B.setReadOnly(True)
        t1lay.addRow(btn_compute_B,self.edit_B)

        tabs.addTab(tab1,'Token va parametrlar')

        tab2=QtWidgets.QWidget()
        t2lay=QtWidgets.QVBoxLayout(tab2)
        sub=QtWidgets.QHBoxLayout()
        btn_gen_keys=QtWidgets.QPushButton('Kalit juftini yarat (private d, public Q)')
        btn_gen_keys.clicked.connect(self.generate_keys)
        sub.addWidget(btn_gen_keys)
        btn_load_keys=QtWidgets.QPushButton('Kalitlarni yuklash fayldan')
        btn_load_keys.clicked.connect(self.load_keys_from_file)
        sub.addWidget(btn_load_keys)
        btn_save_keys=QtWidgets.QPushButton('Kalitlarni saqlash')
        btn_save_keys.clicked.connect(self.save_keys_to_file)
        sub.addWidget(btn_save_keys)
        t2lay.addLayout(sub)

        self.keys_text=QtWidgets.QTextEdit()
        self.keys_text.setReadOnly(True)
        t2lay.addWidget(self.keys_text)
        tabs.addTab(tab2,'Kalitlar')

        tab3=QtWidgets.QWidget()
        t3lay=QtWidgets.QFormLayout(tab3)
        self.msg_input=QtWidgets.QPlainTextEdit()
        self.msg_input.setPlaceholderText("Imzolamoqchi bo'lgan matn yoki fayl mazmuni")
        t3lay.addRow(QtWidgets.QLabel('Xabar (M):'),self.msg_input)
        self.input_private_d=QtWidgets.QLineEdit()
        t3lay.addRow('Private d (dec yoki hex):',self.input_private_d)
        btn_sign=QtWidgets.QPushButton('Imzolash')
        btn_sign.clicked.connect(self.sign_action)
        t3lay.addRow(btn_sign)
        self.sign_output=QtWidgets.QTextEdit()
        self.sign_output.setReadOnly(True)
        t3lay.addRow(QtWidgets.QLabel('Imzo (r, s):'),self.sign_output)
        tabs.addTab(tab3,'Imzolash')

        tab4=QtWidgets.QWidget()
        t4lay=QtWidgets.QFormLayout(tab4)
        self.verify_msg=QtWidgets.QPlainTextEdit()
        t4lay.addRow('Xabar (M):',self.verify_msg)
        self.verify_r=QtWidgets.QLineEdit()
        self.verify_s=QtWidgets.QLineEdit()
        self.verify_Qx=QtWidgets.QLineEdit()
        self.verify_Qy=QtWidgets.QLineEdit()
        t4lay.addRow('r:',self.verify_r)
        t4lay.addRow('s:',self.verify_s)
        t4lay.addRow('Public Q.x:',self.verify_Qx)
        t4lay.addRow('Public Q.y:',self.verify_Qy)
        btn_verify=QtWidgets.QPushButton('Tekshirish')
        btn_verify.clicked.connect(self.verify_action)
        t4lay.addRow(btn_verify)
        self.verify_output=QtWidgets.QLabel('Natija: ---')
        t4lay.addRow(self.verify_output)
        tabs.addTab(tab4,'Tekshirish')

        tab5=QtWidgets.QWidget()
        t5lay=QtWidgets.QVBoxLayout(tab5)
        help_text=QtWidgets.QTextEdit()
        help_text.setReadOnly(True)
        help_text.setHtml(self.help_html())
        t5lay.addWidget(help_text)
        tabs.addTab(tab5,'Yordam / Log')

        self.status=QtWidgets.QStatusBar()
        self.setStatusBar(self.status)
        self.update_ui_state()

    def help_html(self):
        return (
    """
    <div style="font-family: 'Times New Roman', serif;">
        <h3 style="font-size: 24px;">Ilova haqida</h3>
        <p style="font-size: 16px;">Bu ilova O'zDSt 2826:2014 ga yaqin R-parametrli ECDSA variantini sinov maqsadida amalga oshiradi.
        R-token simulyatsiyasi, B parametrining hisoblanishi, kalit yaratish, imzolash va tekshirish imkoniyati mavjud.</p>

        <h4 style="font-size: 24px;">O'zDSt 2826:2014 standarti haqida</h4>
        <p style="font-size: 16px;">O'zDSt 2826:2014 — bu O'zbekistonda qabul qilingan milliy kriptografik standart bo‘lib, elektron raqamli imzo (ECDSA) algoritmini belgilaydi.
        Standart elliptik egri chiziqlar (elliptic curves) asosida ishlaydi va xavfsiz elektron imzo yaratish, shuningdek, ma'lumotlarning yaxlitligini tasdiqlash imkonini beradi.</p>

        <p style="font-size: 16px;">Standartning asosiy komponentlari:</p>
        <ul style="font-size: 16px;">
            <li><strong>p</strong> — maydon moduli, ya’ni elliptik egri chiziq ustida amal qilinadigan son.</li>
            <li><strong>q</strong> — asosiy nuqtaning tartibi, bu nuqta elliptik egri chiziqda tsiklik guruh hosil qiladi.</li>
            <li><strong>Gx, Gy</strong> — bazaviy nuqta koordinatalari, undan kalitlar hosil qilinadi.</li>
            <li><strong>R-parametr</strong> — imzoda ishlatiladigan maxfiy qiymat, token sifatida saqlanishi mumkin.</li>
            <li><strong>B parametr</strong> — R asosida hisoblanadigan yordamchi qiymat.</li>
        </ul>

        <p style="font-size: 16px;">Standart maqsadi — elektron imzo tizimlarida autentifikatsiya, ma’lumot yaxlitligi va rad etilmaslikni ta’minlash. 
        Shuningdek, u milliy xavfsizlik talablariga moslashgan bo‘lib, GOST xesh algoritmi bilan birga ishlaydi.</p>

        <h4 style="font-size: 24px;">Eslatma</h4>
        <ul style="font-size: 16px;">
            <li>Haqiqiy milliy standart parametrlari (p, q, Gx, Gy) va GOST xeshini o'rnatib test o'tkazish kerak.</li>
            <li>R haqiqiy token ichida saqlanadi; bu yerda simulyatsiya sifatida yaratish mumkin.</li>
            <li>Prodyuktsiya muhitida xavfsiz aparat token va tasdiqlangan kutubxonalardan foydalaning.</li>
        </ul>
    </div>
    """
)

    def update_ui_state(self):
        pass

    def generate_R(self):
        self.R_token=secrets.randbits(200)
        self.R_display.setText(str(self.R_token))
        self.status.showMessage('Token R yaratildi (simulyatsiya).')

    def load_R_manual(self):
        txt=self.input_R.text().strip()
        if not txt: QtWidgets.QMessageBox.warning(self,'Xato','R qiymatini kiriting'); return
        try:
            R=int(txt,0)
            if R<=0: raise ValueError()
            self.R_token=R
            self.R_display.setText(str(R))
            self.status.showMessage('R manual yuklandi')
        except: QtWidgets.QMessageBox.critical(self,'Xato','R qiymatini tahlil qilib bo‘lmadi')

    def compute_B_action(self):
        if self.R_token is None: QtWidgets.QMessageBox.warning(self,'Eslatma','Avvalo R ni yarat yoki yuklash'); return
        try:
            a=int(self.edit_a.text().strip(),0)
            b=int(self.edit_b.text().strip(),0)
            B=compute_B_from_R(a,b,self.R_token,self.curve.p)
            self.B_param=B
            self.edit_B.setText(hex(B))
            self.status.showMessage('B parametri hisoblandi')
        except Exception as e:
            QtWidgets.QMessageBox.critical(self,'Xato','B ni hisoblashda xatolik: '+str(e))

    def generate_keys(self):
        d,Q,q=generate_keypair(self.curve,self.R_token)
        self.private_d=d
        self.public_Q=Q
        txt=f"""Private d (dec): {d}\nPrivate d (hex): {hex(d)}\nPublic Q.x: {Q[0]}\nPublic Q.y: {Q[1]}\nq: {q}"""
        self.keys_text.setPlainText(txt)
        self.status.showMessage('Kalitlar yaratildi')

    def save_keys_to_file(self):
        if self.private_d is None or self.public_Q is None:
            QtWidgets.QMessageBox.warning(self,'Xato','Avvalo kalitlarni yaratish kerak'); return
        fname,_=QtWidgets.QFileDialog.getSaveFileName(self,'Kalitlarni saqlash',filter='JSON Files (*.json)')
        if not fname: return
        data={'private_d':str(self.private_d),'public_Qx':str(self.public_Q[0]),'public_Qy':str(self.public_Q[1]),
              'curve':{'p':str(self.curve.p),'a':str(self.curve.a),'b':str(self.curve.b),'q':str(self.curve.q),
                       'Gx':str(self.curve.Gx),'Gy':str(self.curve.Gy)}}
        with open(fname,'w') as f: json.dump(data,f)
        self.status.showMessage('Kalitlar saqlandi')

    def load_keys_from_file(self):
        fname,_=QtWidgets.QFileDialog.getOpenFileName(self,'Kalitlarni yuklash',filter='JSON Files (*.json)')
        if not fname: return
        with open(fname,'r') as f: data=json.load(f)
        self.private_d=int(data['private_d'])
        Qx=int(data['public_Qx']); Qy=int(data['public_Qy'])
        self.public_Q=(Qx,Qy)
        self.keys_text.setPlainText(json.dumps(data,indent=2))
        self.status.showMessage('Kalitlar yuklandi')

    def sign_action(self):
        M=self.msg_input.toPlainText().encode('utf-8')
        d_txt=self.input_private_d.text().strip()
        d=self.private_d if not d_txt else int(d_txt,0)
        if self.R_token is None or self.B_param is None: QtWidgets.QMessageBox.warning(self,'Eslatma',"Avvalo R va B o‘rnatilsin"); return
        r,s=sign_message(self.curve,M,d,self.R_token,self.curve.a,self.B_param)
        self.sign_output.setPlainText(f"r: {r}\ns: {s}\nhex r: {hex(r)}\nhex s: {hex(s)}")
        self.status.showMessage('Xabar imzolandi')

    def verify_action(self):
        M=self.verify_msg.toPlainText().encode('utf-8')
        r=int(self.verify_r.text().strip(),0)
        s=int(self.verify_s.text().strip(),0)
        Qx=int(self.verify_Qx.text().strip(),0)
        Qy=int(self.verify_Qy.text().strip(),0)
        ok=verify_signature(self.curve,M,r,s,(Qx,Qy),self.R_token,self.curve.a,self.B_param)
        self.verify_output.setText('Natija: ' + ("TO‘G‘RI (VALID)" if ok else "NOTO‘G‘RI (INVALID)"))
        self.status.showMessage('Tekshirish tugadi')


def main():
    app=QtWidgets.QApplication(sys.argv)
    win=MainWindow()
    win.show()
    sys.exit(app.exec_())

if __name__=='__main__':
    main()
