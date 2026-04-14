from flask import Flask, request, redirect, url_for, render_template_string, session
import sqlite3
import re
from datetime import datetime
from sklearn.ensemble import IsolationForest
import numpy as np

app = Flask(__name__)
app.secret_key = "secret123"

# ---------------- DATABASE ----------------
def init_db():
    conn = sqlite3.connect('logs.db')
    c = conn.cursor()

    c.execute('''CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        log TEXT,
        timestamp TEXT
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message TEXT,
        type TEXT,
        ip TEXT,
        timestamp TEXT
    )''')

    conn.commit()
    conn.close()

failed_attempts = {}
ip_data = []

# ---------------- AI MODEL ----------------
def detect_anomaly(ip_counts):
    if len(ip_counts) < 5:
        return []

    X = np.array(ip_counts).reshape(-1, 1)
    model = IsolationForest(contamination=0.2)
    model.fit(X)
    preds = model.predict(X)

    return preds

# ---------------- LOG ANALYSIS ----------------
def analyze_log(line):
    alerts = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
    ips = re.findall(ip_pattern, line)

    for ip in ips:
        ip_data.append(len(ip))

        # Suspicious IP
        if not ip.startswith("192.168"):
            alerts.append(("Suspicious IP", ip, "Medium"))

        # Failed login
        if "failed" in line.lower():
            failed_attempts[ip] = failed_attempts.get(ip, 0) + 1

            if failed_attempts[ip] >= 5:
                alerts.append(("Brute Force Attack", ip, "High"))

    return alerts, timestamp

# ---------------- LOGIN ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if request.form['username'] == 'admin' and request.form['password'] == 'admin':
            session['user'] = 'admin'
            return redirect(url_for('index'))
    return """
    <form method="post">
        <h2>Login</h2>
        <input name="username" placeholder="Username"><br>
        <input name="password" type="password" placeholder="Password"><br>
        <button>Login</button>
    </form>
    """

# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

# ---------------- HOME ----------------
@app.route('/')
def index():
    if 'user' not in session:
        return redirect(url_for('login'))

    conn = sqlite3.connect('logs.db')
    c = conn.cursor()

    logs = c.execute("SELECT * FROM logs").fetchall()
    alerts = c.execute("SELECT * FROM alerts").fetchall()

    total_logs = len(logs)
    total_alerts = len(alerts)

    attackers = c.execute("SELECT COUNT(DISTINCT ip) FROM alerts").fetchone()[0]

    conn.close()

    # Graph data
    ip_counts = [len(log[1]) for log in logs]
    anomalies = detect_anomaly(ip_counts)

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Advanced Log Analyzer</title>
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    </head>
    <body class="bg-dark text-light">

    <div class="container mt-4">
        <h1 class="text-center">🔐 Cybersecurity Dashboard</h1>

        <a href="/logout" class="btn btn-danger float-end">Logout</a>

        <form action="/upload" method="post" enctype="multipart/form-data">
            <input type="file" name="logfile" class="form-control">
            <button class="btn btn-success mt-2">Upload</button>
        </form>

        <div class="row mt-4 text-center">
            <div class="col card bg-primary p-3 m-2">
                <h5>Total Logs</h5><h3>{{total_logs}}</h3>
            </div>
            <div class="col card bg-danger p-3 m-2">
                <h5>Alerts</h5><h3>{{total_alerts}}</h3>
            </div>
            <div class="col card bg-warning p-3 m-2">
                <h5>Attackers</h5><h3>{{attackers}}</h3>
            </div>
        </div>

        <canvas id="chart" class="mt-4"></canvas>

        <script>
        var ctx = document.getElementById('chart');
        new Chart(ctx, {
            type: 'bar',
            data: {
                labels: {{range(total_logs)|list}},
                datasets: [{
                    label: 'Log Activity',
                    data: {{ip_counts}},
                }]
            }
        });
        </script>

        <h3 class="mt-4">🚨 Alerts</h3>
        <ul class="list-group">
        {% for alert in alerts %}
            <li class="list-group-item bg-danger text-white">
                {{alert[1]}} | {{alert[2]}} | {{alert[3]}} | {{alert[4]}}
            </li>
        {% endfor %}
        </ul>

    </div>
    </body>
    </html>
    """, logs=logs, alerts=alerts, total_logs=total_logs,
       total_alerts=total_alerts, attackers=attackers, ip_counts=ip_counts)

# ---------------- UPLOAD ----------------
@app.route('/upload', methods=['POST'])
def upload():
    if 'user' not in session:
        return redirect(url_for('login'))

    file = request.files['logfile']

    if file:
        lines = file.read().decode('utf-8').split("\n")

        conn = sqlite3.connect('logs.db')
        c = conn.cursor()

        for line in lines:
            if not line.strip():
                continue

            alerts, timestamp = analyze_log(line)

            c.execute("INSERT INTO logs (log, timestamp) VALUES (?, ?)", (line, timestamp))

            for alert_type, ip, severity in alerts:
                msg = f"{alert_type} from {ip}"
                c.execute("INSERT INTO alerts (message, type, ip, timestamp) VALUES (?, ?, ?, ?)",
                          (msg, severity, ip, timestamp))

        conn.commit()
        conn.close()

    return redirect(url_for('index'))

# ---------------- MAIN ----------------
if __name__ == '__main__':
    init_db()
    app.run(debug=True)