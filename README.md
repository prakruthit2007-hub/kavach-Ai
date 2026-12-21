🛡️ Kavach AI: Multilingual Scam Detection Platform

VTU Mini Project (BCS586) | Academic Year 2026–2027
Department of Computer Science & Engineering, VTU CPGS, Mysuru
Kavach AI is a web-based security tool built to detect digital payment fraud, phishing links, fake KYC alerts, and deceptive UPI requests across Kannada, Hindi, Tamil, and English (including code-mixed Kanglish, Hinglish, and Tanglish), complete with vernacular voice alerts for accessibility.

👥 Team & Guidance

• Team Members: Prakruthi T (4VZ24CS072),
                Raghavendra (4VZ24CS080),
                Swati R Malagi (4VZ24CS111), 
                Vinayak (4VZ24CS120)
• Project Guide: Mrs. Rakshitha V
• Program Coordinator: Dr. G F Ali Ahammed

🌐 Live Deployment

• Web Application: Kavach AI on Render (Allow ~45 seconds for initial cold-start wake-up on Render's free tier)

⚙️ Core System Architecture

1. Deterministic Heuristic & Allowlist Layer: Checks messages against known scam patterns, shortened URLs, UPI collect handles, and an official Indian bank/utility domain allowlist to prevent false alarms.
2. Multimodal OCR & AI Classification Layer: Extracts text from uploaded payment or SMS screenshots using RapidOCR and evaluates content with the Google Gemini Multimodal API to return structured JSON risk verdicts (Safe, Suspicious, High Risk) with plain-language explanations.
3. Vernacular Voice Accessibility Layer: Reads risk warnings aloud in regional Indian languages via the Web Speech API with a server-side gTTS fallback.

🛠️ Technology Stack

• Backend: Python 3.10+, FastAPI, Uvicorn (Port 8081), Google Gemini API, RapidOCR, Pillow, gTTS
• Frontend: HTML5, CSS3, Vanilla JavaScript, Web Speech API
• Deployment & OS: Windows 11 (Development), GitHub, Render

🚀 Local Setup & Execution

bash
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --port 8081
Use code with caution.
(Add your GEMINI_API_KEY inside a backend/.env file before starting the server, then open http://127.0.0.1:8081 in your browser.)
