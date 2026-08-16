/**
 * CodeShield - VS Code Extension Entry Point
 * -----------------------------------------
 * Real-time IDE integration providing live static diagnostics on type,
 * power-efficient AI model audits on Save (Ctrl+S), hover tooltips,
 * quick-fix ignore actions, status bar health indicators, and sidebar sync.
 */

const vscode = require('vscode');
const http = require('http');
const path = require('path');
const { CodeShieldSidebarProvider } = require('./sidebar');

let diagnosticCollection;
let statusBarItem;
let sidebarProvider;
let scanTimer = null;

function activate(context) {
    console.log('CodeShield Security Extension is now active!');
    vscode.window.showInformationMessage('🛡️ CodeShield Security System is active!');

    // Initialize Diagnostic Collection (squiggles in editor)
    diagnosticCollection = vscode.languages.createDiagnosticCollection('codeshield');
    context.subscriptions.push(diagnosticCollection);

    // Initialize Status Bar Item
    statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    statusBarItem.command = 'codeshield.scanActiveDocument';
    statusBarItem.text = '$(shield) CodeShield: Ready';
    statusBarItem.show();
    context.subscriptions.push(statusBarItem);

    // Initialize Webview Sidebar Provider
    sidebarProvider = new CodeShieldSidebarProvider(context.extensionUri);
    context.subscriptions.push(
        vscode.window.registerWebviewViewProvider('codeshield-sidebar', sidebarProvider)
    );

    // Register Hover Provider for Security Details
    context.subscriptions.push(
        vscode.languages.registerHoverProvider({ scheme: 'file' }, {
            provideHover(document, position, token) {
                const diagnostics = diagnosticCollection.get(document.uri);
                if (!diagnostics) return null;

                for (const diag of diagnostics) {
                    if (diag.range.contains(position) && diag.source === 'CodeShield') {
                        const contents = new vscode.MarkdownString();
                        contents.isTrusted = true;
                        contents.appendMarkdown(`### 🛡️ CodeShield: ${diag.code || 'Security Finding'}\n\n`);
                        contents.appendMarkdown(`**Severity**: \`${diag.severityLabel || 'WARNING'}\`  \n`);
                        contents.appendMarkdown(`${diag.message}\n\n`);
                        if (diag.remediation) {
                            contents.appendMarkdown(`**💡 Recommended Fix:**\n> ${diag.remediation}\n`);
                        }
                        return new vscode.Hover(contents);
                    }
                }
                return null;
            }
        })
    );

    // Register Quick Fix / Code Action Provider (Ignore finding action)
    context.subscriptions.push(
        vscode.languages.registerCodeActionsProvider({ scheme: 'file' }, {
            provideCodeActions(document, range, context, token) {
                const actions = [];
                for (const diag of context.diagnostics) {
                    if (diag.source === 'CodeShield') {
                        const ruleId = diag.code || 'finding';
                        const ignoreAction = new vscode.CodeAction(
                            `🛡️ CodeShield: Suppress warning (${ruleId})`,
                            vscode.CodeActionKind.QuickFix
                        );
                        ignoreAction.command = {
                            command: 'codeshield.ignoreFinding',
                            title: 'Ignore Finding',
                            arguments: [document.uri, diag.range.start.line, ruleId]
                        };
                        ignoreAction.isPreferred = true;
                        actions.push(ignoreAction);
                    }
                }
                return actions;
            }
        })
    );

    // Register Extension Commands
    context.subscriptions.push(
        vscode.commands.registerCommand('codeshield.scanActiveDocument', () => {
            if (vscode.window.activeTextEditor) {
                const config = vscode.workspace.getConfiguration('codeshield');
                const enableAI = config.get('enableOllamaAI', false);
                triggerDocumentScan(vscode.window.activeTextEditor.document, enableAI);
            }
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codeshield.checkGitignore', () => {
            runGitignoreAudit();
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codeshield.fixGitignore', () => {
            runGitignoreFix();
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand('codeshield.ignoreFinding', (uri, lineNum, ruleId) => {
            applyInlineIgnoreComment(uri, lineNum, ruleId);
        })
    );

    // Event Listener 1: Fast Static Scan on Typing (Debounced 750ms, 0% CPU overhead)
    vscode.workspace.onDidChangeTextDocument(event => {
        const editor = vscode.window.activeTextEditor;
        if (editor && event.document.uri.toString() === editor.document.uri.toString()) {
            scheduleScan(event.document, false); // Static scan only on type
        }
    });

    // Event Listener 2: Power-Efficient AI Scan on Manual File Save (Ctrl+S)
    let isSavingAI = false;
    vscode.workspace.onWillSaveTextDocument(event => {
        if (event.reason === vscode.TextDocumentSaveReason.Manual) {
            isSavingAI = true;
        }
    });

    vscode.workspace.onDidSaveTextDocument(document => {
        const editor = vscode.window.activeTextEditor;
        if (editor && document.uri.toString() === editor.document.uri.toString()) {
            const config = vscode.workspace.getConfiguration('codeshield');
            const enableAI = config.get('enableOllamaAI', false);
            // Trigger AI only on explicit manual save (Ctrl+S)
            if (isSavingAI && enableAI) {
                isSavingAI = false;
                triggerDocumentScan(document, true);
            } else {
                triggerDocumentScan(document, false);
            }
        }
    });

    vscode.window.onDidChangeActiveTextEditor(editor => {
        if (editor) {
            triggerDocumentScan(editor.document, false);
        }
    });

    // Initial Scan on Activation
    if (vscode.window.activeTextEditor) {
        triggerDocumentScan(vscode.window.activeTextEditor.document, false);
    }
    runGitignoreAudit();
    checkOllamaStatus();
}

function scheduleScan(document, enableAI) {
    const config = vscode.workspace.getConfiguration('codeshield');
    const delay = config.get('scanIntervalMs', 750);

    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(() => {
        triggerDocumentScan(document, enableAI);
    }, delay);
}

let lastAiFindings = [];

function triggerDocumentScan(document, runAI) {
    if (!document || document.isUntitled) return;

    const config = vscode.workspace.getConfiguration('codeshield');
    const backendUrl = config.get('backendUrl', 'http://127.0.0.1:8000');
    const aiConfigured = config.get('enableOllamaAI', false);
    const shouldRunAI = runAI && aiConfigured;

    const payload = JSON.stringify({
        code: document.getText(),
        filename: path.basename(document.fileName),
        enable_ai: shouldRunAI
    });

    if (shouldRunAI) {
        statusBarItem.text = '$(sync~spin) CodeShield: AI Auditing...';
    }

    postHttpRequest(`${backendUrl}/scan`, payload, (err, responseData) => {
        if (err) {
            statusBarItem.text = `$(warning) CodeShield: Server Offline`;
            return;
        }

        const diagnostics = [];
        const ruleFindings = responseData.rule_findings || [];
        
        // If AI was executed, update lastAiFindings cache. Otherwise retain existing AI findings.
        if (shouldRunAI && responseData.ai_analysis && responseData.ai_analysis.findings) {
            lastAiFindings = responseData.ai_analysis.findings;
        }
        const currentAiFindings = lastAiFindings;

        // Deduplicate findings by line number (Static engine takes precedence; AI adds unique uncaught findings)
        const staticLineMap = new Set(ruleFindings.map(f => f.line_number));

        const uniqueAiFindings = currentAiFindings.filter(f => {
            const rawLine = Math.max(1, f.line_number || 1);
            return !staticLineMap.has(rawLine);
        });

        // Map Rule Findings to VS Code Diagnostics
        ruleFindings.forEach(f => {
            const line = Math.max(0, f.line_number - 1);
            const range = new vscode.Range(
                new vscode.Position(line, f.start_col || 0),
                new vscode.Position(line, f.end_col || 100)
            );

            let severity = vscode.DiagnosticSeverity.Warning;
            if (f.severity === 'CRITICAL') severity = vscode.DiagnosticSeverity.Error;
            if (f.severity === 'LOW') severity = vscode.DiagnosticSeverity.Information;

            const diag = new vscode.Diagnostic(range, `${f.title}: ${f.description}`, severity);
            diag.source = 'CodeShield';
            diag.code = f.rule_id;
            diag.severityLabel = f.severity;
            diag.remediation = f.remediation;
            diagnostics.push(diag);
        });

        // Map Unique AI Model Findings to VS Code Diagnostics
        uniqueAiFindings.forEach(f => {
            const rawLine = Math.max(1, f.line_number || 1);
            const maxLineIdx = Math.max(0, (document.lineCount || 100) - 1);
            const line = Math.min(maxLineIdx, rawLine - 1);

            const range = new vscode.Range(
                new vscode.Position(line, 0),
                new vscode.Position(line, 100)
            );

            let severity = vscode.DiagnosticSeverity.Warning;
            if (f.severity === 'CRITICAL') severity = vscode.DiagnosticSeverity.Error;

            const diag = new vscode.Diagnostic(range, `[AI Guard] ${f.title}: ${f.description}`, severity);
            diag.source = 'CodeShield AI Guard';
            diag.code = 'codeshield-ai-guard';
            diag.severityLabel = f.severity;
            diag.remediation = f.remediation;
            diagnostics.push(diag);
        });

        // Set Diagnostics on active editor
        diagnosticCollection.set(document.uri, diagnostics);

        const allUnifiedFindings = ruleFindings.concat(uniqueAiFindings);
        const total = allUnifiedFindings.length;
        const aiSuffix = aiConfigured ? ' (Ctrl+S for AI Guard)' : ' (Static Engine)';

        if (total === 0) {
            statusBarItem.text = `$(shield) CodeShield: Clean${aiSuffix}`;
            statusBarItem.backgroundColor = undefined;
        } else {
            statusBarItem.text = `$(shield) CodeShield: ${total} Risk${total > 1 ? 's' : ''}${aiSuffix}`;
            statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
        }

        // Update Sidebar View
        sidebarProvider.updateState({
            findings: allUnifiedFindings,
            status: total === 0 ? "SECURE" : "RISK",
            aiEnabledInSettings: aiConfigured
        });
    });
}

function runGitignoreAudit() {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders || workspaceFolders.length === 0) return;

    const workspaceRoot = workspaceFolders[0].uri.fsPath;
    const config = vscode.workspace.getConfiguration('codeshield');
    const backendUrl = config.get('backendUrl', 'http://127.0.0.1:8000');

    const payload = JSON.stringify({ workspace_root: workspaceRoot });

    postHttpRequest(`${backendUrl}/gitignore-check`, payload, (err, data) => {
        if (!err && data) {
            sidebarProvider.updateState({ gitignoreHealth: data });

            if (data.status !== 'SECURE' && data.unignored_sensitive_files && data.unignored_sensitive_files.length > 0) {
                vscode.window.showWarningMessage(
                    `🛡️ CodeShield Warning: Unignored secret file(s) found in workspace (${data.unignored_sensitive_files.join(', ')}).`,
                    'Fix .gitignore'
                ).then(selection => {
                    if (selection === 'Fix .gitignore') {
                        runGitignoreFix();
                    }
                });
            }
        }
    });
}

function runGitignoreFix() {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders || workspaceFolders.length === 0) return;

    const workspaceRoot = workspaceFolders[0].uri.fsPath;
    const config = vscode.workspace.getConfiguration('codeshield');
    const backendUrl = config.get('backendUrl', 'http://127.0.0.1:8000');

    const payload = JSON.stringify({
        workspace_root: workspaceRoot,
        entries: [".env", ".env.*", "*.pem", "*.key", "credentials.json", "secrets.json"]
    });

    postHttpRequest(`${backendUrl}/gitignore-fix`, payload, (err, data) => {
        if (!err && data && data.success) {
            vscode.window.showInformationMessage('🛡️ CodeShield: Added secret file protection entries to .gitignore!');
            runGitignoreAudit();
        } else {
            vscode.window.showErrorMessage('CodeShield: Failed to update .gitignore.');
        }
    });
}

function checkOllamaStatus() {
    const config = vscode.workspace.getConfiguration('codeshield');
    const backendUrl = config.get('backendUrl', 'http://127.0.0.1:8000');
    const aiConfigured = config.get('enableOllamaAI', false);

    getHttpRequest(`${backendUrl}/ollama-status`, (err, data) => {
        if (!err && data) {
            sidebarProvider.updateState({
                ollamaStatus: data,
                aiEnabledInSettings: aiConfigured
            });
        }
    });
}

function applyInlineIgnoreComment(uri, lineNum, ruleId) {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;

    const document = editor.document;
    const lineText = document.lineAt(lineNum).text;
    const isPython = document.languageId === 'python' || document.fileName.endsWith('.py');
    const commentPrefix = isPython ? '  # codeshield-ignore: ' : '  // codeshield-ignore: ';

    const newText = lineText + commentPrefix + ruleId;

    editor.edit(editBuilder => {
        editBuilder.replace(
            new vscode.Range(lineNum, 0, lineNum, lineText.length),
            newText
        );
    }).then(success => {
        if (success) {
            triggerDocumentScan(document, false);
        }
    });
}

// Helper HTTP Client
function postHttpRequest(urlStr, jsonBody, callback) {
    const url = new URL(urlStr);
    const req = http.request({
        hostname: url.hostname,
        port: url.port,
        path: url.pathname,
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(jsonBody)
        },
        timeout: 65000
    }, res => {
        let rawData = '';
        res.on('data', chunk => rawData += chunk);
        res.on('end', () => {
            try {
                const parsed = JSON.parse(rawData);
                callback(null, parsed);
            } catch (e) {
                callback(e, null);
            }
        });
    });

    req.on('error', err => callback(err, null));
    req.on('timeout', () => { req.destroy(); callback(new Error('Timeout'), null); });
    req.write(jsonBody);
    req.end();
}

function getHttpRequest(urlStr, callback) {
    const url = new URL(urlStr);
    const req = http.get({
        hostname: url.hostname,
        port: url.port,
        path: url.pathname,
        timeout: 2000
    }, res => {
        let rawData = '';
        res.on('data', chunk => rawData += chunk);
        res.on('end', () => {
            try {
                callback(null, JSON.parse(rawData));
            } catch (e) {
                callback(e, null);
            }
        });
    });

    req.on('error', err => callback(err, null));
    req.on('timeout', () => { req.destroy(); callback(new Error('Timeout'), null); });
}

function deactivate() {
    if (diagnosticCollection) diagnosticCollection.clear();
}

module.exports = { activate, deactivate };
