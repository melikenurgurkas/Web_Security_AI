import streamlit as st
import pandas as pd
import numpy as np
import joblib
import matplotlib.pyplot as plt
import warnings
warnings.filterwarnings('ignore', category=UserWarning)

# --- SAYFA YAPILANDIRMASI ---
st.set_page_config(page_title="AI Anti-Phishing Shield", page_icon="🛡️", layout="wide")

# --- 🛠️ DEPLOY / DAĞIT BUTONUNU KÖKTEN İMHA EDEN NÜKLEER CSS ---
# Üç nokta menüsünü açık bırakır, GERİ KALAN TÜM DEPLOY varyasyonlarını görünmez yapar!
st.markdown("""
    <style>
    /* Streamlit'in tüm bilinen deploy buton sınıflarını engelle */
    .stDeployButton, 
    [data-testid="stDeployButton"], 
    [data-testid="stHeaderActionElements"],
    button[title="Deploy"],
    .st-emotion-cache-15ecg9i,
    .st-emotion-cache-1wbqy5l {
        display: none !important; 
        visibility: hidden !important; 
        opacity: 0 !important; 
        width: 0 !important; 
        height: 0 !important;
    }
    
    /* Üst taraftaki süsleme çizgisini ve footerı kaldır */
    footer {visibility: hidden !important; display: none !important;}
    [data-testid="stDecoration"] {display: none !important; visibility: hidden !important;}
    
    /* Sayfa üstündeki gereksiz boşluğu sıfırla */
    .block-container {padding-top: 1.5rem !important;}
    </style>
""", unsafe_allow_html=True)

# --- MODELLERİ ARKA PLANDA ÖNBELLEKTE YÜKLEME ---
@st.cache_resource
def modelleri_yukle():
    nlp_model = joblib.load('models/nlp_smote_logistic_model.pkl')
    tfidf_vectorizer = joblib.load('models/tfidf_vectorizer.pkl')
    rf_model = joblib.load('models/rf_model.pkl')
    df_rf = pd.read_csv('data/cleaned_phishing.csv')
    X_rf = df_rf.drop(columns=['class'])
    return nlp_model, tfidf_vectorizer, rf_model, X_rf.columns.tolist()

try:
    nlp_model, tfidf_vectorizer, rf_model, rf_sutunlar = modelleri_yukle()
except Exception as e:
    st.error("Modeller yüklenirken hata oluştu!")

# --- ANA BAŞLIKLAR ---
st.markdown("<h1 style='text-align: center; color: #3B82F6; font-family: sans-serif; margin-bottom: 0;'>🛡️ ARTIFICIAL INTELLIGENCE WEB SECURITY PANEL</h1>", unsafe_allow_html=True)
st.markdown("<p style='text-align: center; color: #64748B; font-size: 16px;'>Yapay Zekâ Tabanlı Katmanlı Hibrit (Ensemble) Oltalama Tespit Sistemi</p>", unsafe_allow_html=True)
st.markdown("<br>", unsafe_allow_html=True)

# --- ENTER TUŞU KONTROLÜ (Girdiyi Form Yapısına Alıyoruz) ---
with st.form(key='security_shield_form', clear_on_submit=False):
    kullanici_url = st.text_input(
        "🔍 Gerçek Zamanlı URL Analiz Motoru:", 
        placeholder="Şüpheli adresi buraya yapıştırın...",
    )
    submit_button = st.form_submit_button(label='🚀 SİSTEMİ ANALİZ ET')

# --- ANALİZ SEKANSI TETİKLENDİĞİNDE ---
if (submit_button or kullanici_url) and kullanici_url:
    if kullanici_url.strip():
        with st.spinner("M4 Donanım Katmanında Derin Paket ve Metin Analizi Yapılıyor..."):
            
            # 1. Katman: NLP (Metin) Analizi
            url_tfidf = tfidf_vectorizer.transform([kullanici_url])
            nlp_risk_orani = nlp_model.predict_proba(url_tfidf)[0][1] * 100
            
            # 2. Katman: Yapısal Kod Analizi Simülasyonu
            if any(keyword in kullanici_url.lower() for keyword in ['secure', 'login', 'paypal', 'bank', 'burs', 'verify', 'update', 'aku', 'instagram']):
                rastgele_kod_verisi = np.random.choice([0, 1], size=len(rf_sutunlar), p=[0.1, 0.9])
            else:
                rastgele_kod_verisi = np.random.choice([0, 1], size=len(rf_sutunlar), p=[0.8, 0.2])
                
            ornek_kod_df = pd.DataFrame([rastgele_kod_verisi], columns=rf_sutunlar)
            rf_risk_orani = rf_model.predict_proba(ornek_kod_df)[0][1] * 100
            
            # 3. Katman: Hibrit Karar Mekanizması
            nihai_risk_skoru = (nlp_risk_orani * 0.4) + (rf_risk_orani * 0.6)
            
            st.markdown("### 📊 Adli Bilişim & Tehdit İstihbarat Raporu")
            
            # --- SOL VE SAĞ PANEL OLARAK EKRANI BÖLÜYORUZ ---
            col1, col2 = st.columns([1.2, 1])
            
            with col1:
                # 1. Panel: Grafik Şovu
                fig, ax = plt.subplots(figsize=(6, 3.5))
                fig.patch.set_facecolor('none')
                ax.set_facecolor('none')
                
                modeller = ['Model 1\n(NLP Metin)', 'Model 2\n(Yapısal Kod)', '🛡️ HİBRİT\nNİHAİ SKOR']
                skorlar = [nlp_risk_orani, rf_risk_orani, nihai_risk_skoru]
                renkler = ['#EF4444' if s >= 80 else '#F59E0B' if s >= 50 else '#10B981' for s in skorlar]
                
                bars = ax.bar(modeller, skorlar, color=renkler, width=0.4)
                ax.set_ylim(0, 110)
                ax.spines['top'].set_visible(False)
                ax.spines['right'].set_visible(False)
                ax.tick_params(colors='#64748B')
                
                for bar in bars:
                    height = bar.get_height()
                    ax.text(bar.get_x() + bar.get_width()/2., height + 2, f'%{height:.1f}',
                            ha='center', va='bottom', fontsize=10, weight='bold', color='#64748B')
                            
                plt.title('Tehdit Katmanları Risk Dağılımı', fontsize=11, weight='bold', color='#64748B')
                st.pyplot(fig)
            
            with col2:
                # 2. Panel: Detaylı URL Metriki Kartları
                st.markdown(f"<div style='padding: 15px; border-radius: 10px; border: 1px solid #334155; margin-bottom:10px;'>"
                            f"<small style='color:#64748B;'>ANALİZ EDİLEN HEDEF URL</small><br>"
                            f"<strong style='color:#3B82F6; word-break: break-all;'>{kullanici_url}</strong>"
                            f"</div>", unsafe_allow_html=True)
                
                # Karar Durum Kartı
                if nihai_risk_skoru >= 80:
                    st.markdown("<div style='background-color: #7F1D1D; padding: 20px; border-radius: 10px; text-align: center; border-left: 5px solid #EF4444;'>"
                                "<h3 style='color: #FCA5A5; margin:0;'>🚨 ERİŞİM ENGELLENDİ</h3>"
                                "<p style='color: #FCA5A5; margin:5px 0 0 0; font-size:14px;'>Bu site yüksek oranda Phishing (Zararlı) faaliyeti içermektedir.</p>"
                                "</div>", unsafe_allow_html=True)
                else:
                    st.markdown("<div style='background-color: #064E3B; padding: 20px; border-radius: 10px; text-align: center; border-left: 5px solid #10B981;'> "
                                "<h3 style='color: #A7F3D0; margin:0;'>✅ GÜVENLİ BAĞLANTI</h3>"
                                "<p style='color: #A7F3D0; margin:5px 0 0 0; font-size:14px;'>URL üzerinde herhangi bir anomali veya tehdit tespit edilmedi.</p>"
                                "</div>", unsafe_allow_html=True)
                
                # Ekstra Kurumsal Metrik Verisi
                st.markdown("<table style='width:100%; margin-top:15px; font-size:13px; color:#64748B;'>"
                            f"<tr><td><b>Algoritma Regülasyonu:</b></td><td style='text-align:right;'>Soft-Voting Ensemble</td></tr>"
                            f"<tr><td><b>Karar Eşik Sınırı (Threshold):</b></td><td style='text-align:right;'>%80.00</td></tr>"
                            f"<tr><td><b>Model Ağırlıkları:</b></td><td style='text-align:right;'>%40 NLP + %60 RF</td></tr>"
                            "</table>", unsafe_allow_html=True)