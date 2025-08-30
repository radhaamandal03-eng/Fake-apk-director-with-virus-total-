import streamlit as st
from apkutils2 import APK
import zipfile
import re
import requests
import time

# ---------------- CONFIG ----------------
VT_API_KEY = "a663757528087670fc08d5fb345be1d7c664941eb26842c94c651e2c9f647354"  # 👈 Replace with your real key


# ---------------- VirusTotal Functions ----------------
def scan_with_virustotal(apk_path, api_key):
    try:
        with open(apk_path, "rb") as file:
            files = {"file": file}
            headers = {"x-apikey": api_key}
            response = requests.post("https://www.virustotal.com/api/v3/files", files=files, headers=headers)

            if response.status_code == 200:
                json_response = response.json()
                scan_id = json_response["data"]["id"]
                return scan_id
            else:
                return f"Error uploading to VirusTotal: {response.status_code} - {response.text}"
    except Exception as e:
        return f"Exception: {str(e)}"


def get_vt_report(scan_id, api_key, retries=10, delay=5):
    """
    Poll VirusTotal until analysis is completed or retries exhausted.
    """
    try:
        url = f"https://www.virustotal.com/api/v3/analyses/{scan_id}"
        headers = {"x-apikey": api_key}

        for attempt in range(retries):
            response = requests.get(url, headers=headers)
            if response.status_code == 200:
                data = response.json()
                status = data["data"]["attributes"]["status"]

                if status == "completed":
                    return data
                else:
                    time.sleep(delay)  # wait before retry
            else:
                return {"error": f"Report Error: {response.status_code} - {response.text}"}

        return {"error": "Report not ready after multiple retries."}
    except Exception as e:
        return {"error": str(e)}


# ---------------- APK Analyzer Function ----------------
def analyze_apk(apk_path):
    result = {}
    try:
        apk = APK(apk_path)
        manifest_dict = apk.get_manifest()

        # --- App Info ---
        result['App Name'] = manifest_dict.get("application", {}).get("@android:label", "Unknown")
        result['Package Name'] = manifest_dict.get("@package", "Unknown")

        # --- Permissions ---
        permissions = []
        if "uses-permission" in manifest_dict:
            uses_perm = manifest_dict["uses-permission"]
            if isinstance(uses_perm, list):
                permissions = [p.get("@android:name", "") for p in uses_perm]
            elif isinstance(uses_perm, dict):
                permissions = [uses_perm.get("@android:name", "")]
        result['Permissions'] = permissions

        # --- Suspicious Permissions ---
        suspicious_permissions_list = ["SEND_SMS", "READ_SMS", "READ_CONTACTS", "READ_PHONE_STATE"]
        suspicious_permissions = [p for p in permissions if any(s in p for s in suspicious_permissions_list)]
        result['Suspicious Permissions'] = suspicious_permissions

        # --- Debuggable Flag ---
        application = manifest_dict.get("application", {})
        debuggable = application.get("@android:debuggable", "false")
        result['Debuggable'] = debuggable

        # --- Exported Components ---
        exported_count = 0
        for k, v in manifest_dict.get("application", {}).items():
            if isinstance(v, dict) and v.get("@exported") == "true":
                exported_count += 1
        result['Exported Components'] = exported_count

        # --- URLs from DEX ---
        urls_found = []
        with zipfile.ZipFile(apk_path, 'r') as z:
            for file in z.namelist():
                if file.startswith("classes") and file.endswith(".dex"):
                    dex_data = z.read(file)
                    urls = re.findall(rb"(https?://[^\s\"'>]+)", dex_data)
                    for u in urls:
                        urls_found.append(u.decode("utf-8", errors="ignore"))
        result['URLs'] = urls_found

        # --- Rule-based Fake Score ---
        score = 0
        score += len(suspicious_permissions) * 2
        score += exported_count * 1
        score += len([u for u in urls_found if u.startswith("http://")]) * 3
        if debuggable == "true":
            score += 2

        result['Fake Score'] = score
        if score >= 6:
            result['Verdict'] = "🚨 FAKE APK"
        elif score >= 3:
            result['Verdict'] = "⚠ SUSPICIOUS APK"
        else:
            result['Verdict'] = "✅ SAFE APK"

    except Exception as e:
        result['Error'] = str(e)

    return result


# ---------------- Streamlit UI ----------------
st.set_page_config(page_title="Fake Banking APK Detector", layout="wide")
st.title("💰 Fake Banking APK Detector + VirusTotal Scanner")
st.markdown("Upload any APK to detect suspicious or fake banking apps.\nAlso scans via VirusTotal.")

uploaded_file = st.file_uploader("Upload APK", type=["apk"])

if uploaded_file is not None:
    # Save temporarily
    apk_path = "temp.apk"
    with open(apk_path, "wb") as f:
        f.write(uploaded_file.getbuffer())

    st.info("Analyzing APK locally...")
    result = analyze_apk(apk_path)

    if 'Error' in result:
        st.error(f"❌ Error analyzing APK: {result['Error']}")
    else:
        # App Info
        st.subheader("📱 App Info")
        st.write(f"**App Name:** {result['App Name']}")
        st.write(f"**Package Name:** {result['Package Name']}")

        # Permissions
        st.subheader("🔑 Permissions")
        st.write(result['Permissions'])

        if result['Suspicious Permissions']:
            st.warning("⚠ Suspicious Permissions Detected:")
            st.write(result['Suspicious Permissions'])

        # Debuggable & Exported Components
        st.subheader("⚙️ App Flags")
        st.write(f"**Debuggable:** {result['Debuggable']}")
        st.write(f"**Exported Components Count:** {result['Exported Components']}")

        # URLs
        if result['URLs']:
            st.subheader("🌐 URLs found in DEX")
            for url in result['URLs'][:10]:
                if url.startswith("http://"):
                    st.error(url)
                else:
                    st.success(url)

        # Verdict
        st.subheader("🛡️ Verdict")
        if result['Verdict'] == "🚨 FAKE APK":
            st.error(f"Fake Score: {result['Fake Score']} → {result['Verdict']}")
        elif result['Verdict'] == "⚠ SUSPICIOUS APK":
            st.warning(f"Fake Score: {result['Fake Score']} → {result['Verdict']}")
        else:
            st.success(f"Fake Score: {result['Fake Score']} → {result['Verdict']}")

        # VirusTotal Scan
        st.subheader("🧪 VirusTotal Scan")
        if not VT_API_KEY:
            st.warning("⚠ Please set your VirusTotal API key in the code to enable scanning.")
        else:
            with st.spinner("Uploading to VirusTotal..."):
                scan_id = scan_with_virustotal(apk_path, VT_API_KEY)

                if isinstance(scan_id, str) and scan_id.startswith(("Error", "Exception")):
                    st.error(scan_id)
                else:
                    st.success(f"Uploaded! Scan ID: `{scan_id}`")

                    # Show Report Summary
                    with st.spinner("Fetching report from VirusTotal..."):
                        report = get_vt_report(scan_id, VT_API_KEY, retries=12, delay=5)

                        if report and "data" in report:
                            stats = report["data"]["attributes"]["stats"]
                            harmless = stats.get("harmless", 0)
                            malicious = stats.get("malicious", 0)
                            suspicious = stats.get("suspicious", 0)
                            undetected = stats.get("undetected", 0)

                            if malicious > 0 or suspicious > 0:
                                st.error(f"**Harmless:** {harmless} | **Malicious:** {malicious} | **Suspicious:** {suspicious} | **Undetected:** {undetected}")
                            else:
                                st.success(f"**Harmless:** {harmless} | **Malicious:** {malicious} | **Suspicious:** {suspicious} | **Undetected:** {undetected}")
                        else:
                            st.warning("Report not ready or unavailable. Try again later.")

    st.info("Analysis Completed ✅")
