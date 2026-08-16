/**
 * CodeShield - Sidebar Webview Provider
 * ------------------------------------
 * Manages the interactive Security Dashboard in the VS Code sidebar.
 */

const vscode = require('vscode');

function CodeShieldSidebarProvider(extensionUri, extensionState) {
    this._extensionUri = extensionUri;
    this.state = extensionState || {
        status: "UNKNOWN",
        findings: [],
        gitignoreHealth: null,
        ollamaStatus: null,
        aiEnabledInSettings: false
    };
    this._view = null;
}

CodeShieldSidebarProvider.prototype.resolveWebviewView = function(webviewView, context, token) {
    this._view = webviewView;

    webviewView.webview.options = {
        enableScripts: true,
        localResourceRoots: [this._extensionUri]
    };

    webviewView.webview.html = this._getHtmlForWebview(webviewView.webview);

    webviewView.webview.onDidReceiveMessage(function(data) {
        if (!data) return;
        if (data.type === 'runScan') {
            vscode.commands.executeCommand('codeshield.scanActiveDocument');
        } else if (data.type === 'checkGitignore') {
            vscode.commands.executeCommand('codeshield.checkGitignore');
        } else if (data.type === 'fixGitignore') {
            vscode.commands.executeCommand('codeshield.fixGitignore');
        }
    });

    this.updateState(this.state);
};

CodeShieldSidebarProvider.prototype.updateState = function(newState) {
    this.state = Object.assign({}, this.state, newState);
    if (this._view) {
        this._view.webview.postMessage({
            type: 'update',
            data: this.state
        });
    }
};

CodeShieldSidebarProvider.prototype._getHtmlForWebview = function(webview) {
    return '<!DOCTYPE html>\n' +
'<html lang="en">\n' +
'<head>\n' +
'    <meta charset="UTF-8">\n' +
'    <meta name="viewport" content="width=device-width, initial-scale=1.0">\n' +
'    <title>CodeShield Dashboard</title>\n' +
'    <style>\n' +
'        body {\n' +
'            font-family: var(--vscode-font-family, system-ui, sans-serif);\n' +
'            padding: 12px;\n' +
'            color: var(--vscode-foreground);\n' +
'            background-color: var(--vscode-sideBar-background);\n' +
'        }\n' +
'        .header {\n' +
'            display: flex;\n' +
'            align-items: center;\n' +
'            justify-content: space-between;\n' +
'            margin-bottom: 16px;\n' +
'            padding-bottom: 8px;\n' +
'            border-bottom: 1px solid var(--vscode-widget-border, #333);\n' +
'        }\n' +
'        .title {\n' +
'            font-size: 16px;\n' +
'            font-weight: 700;\n' +
'            display: flex;\n' +
'            align-items: center;\n' +
'            gap: 6px;\n' +
'        }\n' +
'        .card {\n' +
'            background: var(--vscode-editor-background);\n' +
'            border: 1px solid var(--vscode-widget-border, #444);\n' +
'            border-radius: 6px;\n' +
'            padding: 12px;\n' +
'            margin-bottom: 12px;\n' +
'        }\n' +
'        .status-badge {\n' +
'            display: inline-block;\n' +
'            padding: 3px 8px;\n' +
'            border-radius: 12px;\n' +
'            font-size: 11px;\n' +
'            font-weight: bold;\n' +
'            text-transform: uppercase;\n' +
'        }\n' +
'        .status-secure { background-color: #1e4620; color: #4ec9b0; }\n' +
'        .status-warning { background-color: #5a4000; color: #ce9178; }\n' +
'        .status-critical { background-color: #5c1414; color: #f44747; }\n' +
'        .btn {\n' +
'            background-color: var(--vscode-button-background);\n' +
'            color: var(--vscode-button-foreground);\n' +
'            border: none;\n' +
'            padding: 6px 12px;\n' +
'            border-radius: 4px;\n' +
'            cursor: pointer;\n' +
'            width: 100%;\n' +
'            margin-top: 6px;\n' +
'            font-weight: 600;\n' +
'        }\n' +
'        .btn:hover {\n' +
'            background-color: var(--vscode-button-hoverBackground);\n' +
'        }\n' +
'        .finding-item {\n' +
'            padding: 8px;\n' +
'            border-left: 3px solid #ff4444;\n' +
'            background: var(--vscode-input-background, #222);\n' +
'            margin-bottom: 6px;\n' +
'            border-radius: 0 4px 4px 0;\n' +
'            font-size: 12px;\n' +
'        }\n' +
'        .finding-item.secret { border-left-color: #ff0055; }\n' +
'        .finding-item.vulnerability { border-left-color: #ffaa00; }\n' +
'        .sev-tag {\n' +
'            font-size: 10px;\n' +
'            padding: 1px 4px;\n' +
'            border-radius: 3px;\n' +
'            background: #444;\n' +
'            margin-right: 4px;\n' +
'        }\n' +
'        .tip-banner {\n' +
'            font-size: 11px;\n' +
'            color: #888;\n' +
'            margin-top: 4px;\n' +
'            font-style: italic;\n' +
'        }\n' +
'    </style>\n' +
'</head>\n' +
'<body>\n' +
'    <div class="header">\n' +
'        <div class="title">🛡️ CodeShield Live</div>\n' +
'        <span id="overallStatus" class="status-badge status-secure">ACTIVE</span>\n' +
'    </div>\n' +
'\n' +
'    <div class="card">\n' +
'        <div style="font-size: 12px; font-weight: bold; margin-bottom: 6px;">Workspace Leak Health</div>\n' +
'        <div id="gitignoreInfo" style="font-size: 12px; color: #aaa;">Checking workspace .gitignore...</div>\n' +
'        <button class="btn" id="btnFixGitignore" style="margin-top: 8px; display: none;">Auto-Protect .gitignore</button>\n' +
'    </div>\n' +
'\n' +
'    <div class="card">\n' +
'        <div style="font-size: 12px; font-weight: bold; margin-bottom: 6px;">AI Guard</div>\n' +
'        <div id="ollamaInfo" style="font-size: 12px; color: #aaa;">Checking AI Guard status...</div>\n' +
'        <div id="ollamaTip" class="tip-banner">💡 Press <b>Ctrl + S</b> to trigger AI Guard Audit.</div>\n' +
'    </div>\n' +
'\n' +
'    <div class="card">\n' +
'        <div style="display: flex; justify-content: space-between; font-size: 12px; font-weight: bold; margin-bottom: 8px;">\n' +
'            <span>Active Findings (<span id="findingCount">0</span>)</span>\n' +
'            <a href="#" id="refreshBtn" style="color: var(--vscode-textLink-foreground); text-decoration: none;">Refresh</a>\n' +
'        </div>\n' +
'        <div id="findingsList" style="max-height: 250px; overflow-y: auto;">\n' +
'            <div style="font-size: 12px; color: #888; text-align: center; padding: 12px;">No active security risks detected in editor.</div>\n' +
'        </div>\n' +
'    </div>\n' +
'\n' +
'    <script>\n' +
'        var vscode = acquireVsCodeApi();\n' +
'\n' +
'        document.getElementById("refreshBtn").addEventListener("click", function(e) {\n' +
'            e.preventDefault();\n' +
'            vscode.postMessage({ type: "runScan" });\n' +
'        });\n' +
'\n' +
'        document.getElementById("btnFixGitignore").addEventListener("click", function() {\n' +
'            vscode.postMessage({ type: "fixGitignore" });\n' +
'        });\n' +
'\n' +
'        window.addEventListener("message", function(event) {\n' +
'            var message = event.data;\n' +
'            if (message && message.type === "update") {\n' +
'                render(message.data);\n' +
'            }\n' +
'        });\n' +
'\n' +
'        function render(data) {\n' +
'            var findings = data.findings || [];\n' +
'            document.getElementById("findingCount").innerText = findings.length;\n' +
'            var listEl = document.getElementById("findingsList");\n' +
'            \n' +
'            if (findings.length === 0) {\n' +
'                listEl.innerHTML = "<div style=\\"font-size: 12px; color: #888; text-align: center; padding: 12px;\\">✓ Clean! No security issues detected.</div>";\n' +
'                document.getElementById("overallStatus").innerText = "SECURE";\n' +
'                document.getElementById("overallStatus").className = "status-badge status-secure";\n' +
'            } else {\n' +
'                var hasCritical = findings.some(function(f) { return f.severity === "CRITICAL"; });\n' +
'                document.getElementById("overallStatus").innerText = hasCritical ? "CRITICAL" : "RISKS";\n' +
'                document.getElementById("overallStatus").className = hasCritical ? "status-badge status-critical" : "status-badge status-warning";\n' +
'\n' +
'                var itemsHtml = "";\n' +
'                for (var i = 0; i < findings.length; i++) {\n' +
'                    var f = findings[i];\n' +
'                    itemsHtml += "<div class=\\"finding-item " + (f.finding_type || "vulnerability") + "\\">" +\n' +
'                        "<div><span class=\\"sev-tag\\">" + f.severity + "</span> <strong>Line " + f.line_number + "</strong>: " + f.title + "</div>" +\n' +
'                        "<div style=\\"color: #bbb; margin-top: 3px; font-size: 11px;\\">" + f.description + "</div>" +\n' +
'                        "</div>";\n' +
'                }\n' +
'                listEl.innerHTML = itemsHtml;\n' +
'            }\n' +
'\n' +
'            var g = data.gitignoreHealth;\n' +
'            var gEl = document.getElementById("gitignoreInfo");\n' +
'            var fixBtn = document.getElementById("btnFixGitignore");\n' +
'            if (g) {\n' +
'                if (g.status === "SECURE") {\n' +
'                    gEl.innerHTML = "✓ .gitignore is healthy (Score: " + g.health_score + "/100)";\n' +
'                    gEl.style.color = "#4ec9b0";\n' +
'                    fixBtn.style.display = "none";\n' +
'                } else {\n' +
'                    var unignored = (g.unignored_sensitive_files || []).join(", ");\n' +
'                    gEl.innerHTML = "⚠️ Risks: Unignored secret files (" + (unignored || "Missing entries") + ")";\n' +
'                    gEl.style.color = "#ce9178";\n' +
'                    fixBtn.style.display = "block";\n' +
'                }\n' +
'            }\n' +
'\n' +
'            var o = data.ollamaStatus;\n' +
'            var oEl = document.getElementById("ollamaInfo");\n' +
'            var tipEl = document.getElementById("ollamaTip");\n' +
'            var aiEnabled = data.aiEnabledInSettings;\n' +
'\n' +
'            if (!aiEnabled) {\n' +
'                oEl.innerHTML = "⚪ Disabled in VS Code Settings (Static Engine Active)";\n' +
'                oEl.style.color = "#aaa";\n' +
'                tipEl.innerHTML = "💡 Enable <b>codeshield.enableOllamaAI</b> in Settings to activate AI Guard.";\n' +
'            } else if (o) {\n' +
'                if (o.available) {\n' +
'                    oEl.innerHTML = "🟢 AI Guard model ready. (Model: " + (o.active_model || "llama3") + ")";\n' +
'                    oEl.style.color = "#4ec9b0";\n' +
'                    tipEl.innerHTML = "💡 Press <b>Ctrl + S</b> to trigger AI Guard Audit.";\n' +
'                } else {\n' +
'                    oEl.innerHTML = "⚪ AI Guard Offline";\n' +
'                    oEl.style.color = "#aaa";\n' +
'                    tipEl.innerHTML = "💡 Start AI Guard backend service to enable AI Auditing.";\n' +
'                }\n' +
'            }\n' +
'        }\n' +
'    </script>\n' +
'</body>\n' +
'</html>';
};

module.exports = { CodeShieldSidebarProvider };
