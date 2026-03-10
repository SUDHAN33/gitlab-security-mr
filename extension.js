// UPDATED: Complete rewrite to add security vulnerability scanning using GitHub Copilot
// This extension now monitors ALL commits (on any branch), scans for security vulnerabilities,
// and creates GitLab MRs with detailed security findings categorized by severity

const vscode = require('vscode');
const axios = require('axios');

let autoScanDisposable = null;
let outputChannel = null;
let lastCommitHash = null; // Track last commit to detect new commits
let lastScanVulnerabilities = []; // Store vulnerabilities for fixing
let fixedVulnerabilityIds = new Set(); // Track which vulnerabilities have been fixed
let selectedCopilotModelFamily = null; // Session cache: tracks the model chosen for scanning

async function activate(context) {
    // UPDATED: Create output channel for debugging
    outputChannel = vscode.window.createOutputChannel('GitLab Security Scanner');
    outputChannel.appendLine('='.repeat(80));
    outputChannel.appendLine('GitLab Security MR Scanner activated');
    outputChannel.appendLine('Timestamp: ' + new Date().toISOString());
    outputChannel.appendLine('='.repeat(80));
    console.log('GitLab Security MR Scanner activated');

    // Initialize auto-scan if enabled
    const config = vscode.workspace.getConfiguration('gitlabSecurityMr');
    if (config.get('autoScanEnabled', true)) {
        enableAutoScan(context);
    }

    // -----------------------------
    // Command: Set GitLab Token
    // -----------------------------
    const setTokenCommand = vscode.commands.registerCommand('gitlabSecurityMr.setToken', async () => {
        const tokenInput = await vscode.window.showInputBox({
            prompt: 'Enter your GitLab Personal Access Token (needs api scope)',
            password: true,
            ignoreFocusOut: true,
            placeHolder: 'glpat-xxxxxxxxxxxxxxxxxxxx'
        });

        if (!tokenInput) {
            vscode.window.showWarningMessage('GitLab token not provided.');
            return;
        }

        // Simple trim - remove only leading/trailing whitespace
        const token = tokenInput.trim();
        
        // Basic validation
        if (token.length < 10) {
            vscode.window.showErrorMessage('Invalid token: Token is too short. GitLab tokens are typically 20+ characters.');
            return;
        }
        
        // Log token info (masked)
        outputChannel.appendLine(`\nStoring GitLab token...`);
        outputChannel.appendLine(`Token length: ${token.length} characters`);
        outputChannel.appendLine(`Token prefix: ${token.substring(0, Math.min(6, token.length))}...`);

        await context.secrets.store('gitlabToken', token);
        vscode.window.showInformationMessage('✓ GitLab token saved securely.');
    });

    // -----------------------------
    // Command: Enable Auto-Scan
    // UPDATED: Enable automatic security scanning on ALL commits (any branch)
    // -----------------------------
    const enableAutoScanCommand = vscode.commands.registerCommand('gitlabSecurityMr.enableAutoScan', async () => {
        await vscode.workspace.getConfiguration('gitlabSecurityMr').update('autoScanEnabled', true);
        enableAutoScan(context);
        vscode.window.showInformationMessage('✓ Auto-scan enabled for all commits on any branch');
    });

    // -----------------------------
    // Command: Disable Auto-Scan
    // UPDATED: New command to disable automatic security scanning
    // -----------------------------
    const disableAutoScanCommand = vscode.commands.registerCommand('gitlabSecurityMr.disableAutoScan', async () => {
        await vscode.workspace.getConfiguration('gitlabSecurityMr').update('autoScanEnabled', false);
        if (autoScanDisposable) {
            autoScanDisposable.dispose();
            autoScanDisposable = null;
        }
        vscode.window.showInformationMessage('✓ Auto-scan disabled');
    });

    // -----------------------------
    // Command: Scan and Create MR
    // UPDATED: Main command that scans code changes for security vulnerabilities
    // and creates GitLab MR with findings in description
    // -----------------------------
    const scanAndCreateMRCommand = vscode.commands.registerCommand('gitlabSecurityMr.scanAndCreateMR', async () => {
        await scanAndCreateMR(context);
    });

    // -----------------------------
    // Command: Fix Issues using Copilot
    // NEW: Allow users to fix vulnerabilities using Copilot
    // -----------------------------
    const fixIssuesCommand = vscode.commands.registerCommand('gitlabSecurityMr.fixIssues', async () => {
        await fixIssuesUsingCopilot(context);
    });

    // -----------------------------
    // Command: Change Scan Model
    // NEW: Let user re-select which Copilot model to use for scanning,
    // overriding any cached/auto-detected model.
    // -----------------------------
    const changeScanModelCommand = vscode.commands.registerCommand('gitlabSecurityMr.changeScanModel', async () => {
        // Clear cached selection so selectWorkingCopilotModel will prompt again
        selectedCopilotModelFamily = null;
        await context.globalState.update('preferredCopilotModelFamily', undefined);

        outputChannel.appendLine('\nCleared model cache — prompting user to re-select...');
        outputChannel.show(true);

        const allModels = await vscode.lm.selectChatModels({ vendor: 'copilot' });
        if (allModels.length === 0) {
            vscode.window.showErrorMessage('No Copilot models available. Ensure GitHub Copilot is enabled.');
            return;
        }

        const items = allModels.map(m => ({
            label: m.family,
            description: m.id || m.version || '',
            detail: 'Select the same model you have active in your Copilot Chat panel',
            model: m
        }));

        const picked = await vscode.window.showQuickPick(items, {
            placeHolder: 'Choose the Copilot model to use for security scanning',
            title: 'Change Copilot Scan Model',
            ignoreFocusOut: true
        });

        if (!picked) {
            vscode.window.showInformationMessage('Model selection cancelled — previous setting retained.');
            return;
        }

        selectedCopilotModelFamily = picked.model.family;
        await context.globalState.update('preferredCopilotModelFamily', picked.model.family);

        outputChannel.appendLine(`✓ Scan model changed to: ${picked.model.family}`);
        vscode.window.showInformationMessage(
            `✓ Security scan will now use: ${picked.model.family}. This preference is saved for future sessions.`
        );
    });

    context.subscriptions.push(
        setTokenCommand,
        enableAutoScanCommand,
        disableAutoScanCommand,
        scanAndCreateMRCommand,
        fixIssuesCommand,
        changeScanModelCommand
    );
}

// UPDATED: Enable auto-scan functionality to monitor git operations on ALL branches
// FIX #1: Improved commit detection by tracking commit hash changes
function enableAutoScan(context) {
    if (autoScanDisposable) {
        return; // Already enabled
    }

    const gitExtension = vscode.extensions.getExtension('vscode.git');
    if (!gitExtension) {
        return;
    }

    const git = gitExtension.exports.getAPI(1);
    const repo = git.repositories[0];
    
    if (!repo) return;
    
    // Initialize with current commit and uncommitted changes count
    lastCommitHash = repo.state.HEAD?.commit;
    let lastUncommittedCount = (repo.state.workingTreeChanges?.length || 0) + (repo.state.indexChanges?.length || 0);
    outputChannel.appendLine(`Initial commit hash: ${lastCommitHash?.substring(0, 7)}`);
    outputChannel.appendLine(`Initial uncommitted changes: ${lastUncommittedCount}`);
    
    // Monitor git repository state changes (commits and syncs)
    autoScanDisposable = repo.state.onDidChange(() => {
        const currentCommit = repo.state.HEAD?.commit;
        const branch = repo.state.HEAD?.name;
        const currentUncommittedCount = (repo.state.workingTreeChanges?.length || 0) + (repo.state.indexChanges?.length || 0);
        
        // FIX: Detect new commits (local) or pulled commits (sync)
        if (currentCommit && currentCommit !== lastCommitHash) {
            // Improved detection logic:
            // - If uncommitted changes dropped to 0, it was a local commit (files were committed)
            // - If uncommitted changes stayed > 0 or stayed same, it was likely a sync/pull
            const wasLocalCommit = lastUncommittedCount > 0 && currentUncommittedCount === 0;
            
            outputChannel.appendLine(`\n🔍 COMMIT CHANGE DETECTED!`);
            outputChannel.appendLine(`Previous commit: ${lastCommitHash?.substring(0, 7)}`);
            outputChannel.appendLine(`Current commit: ${currentCommit.substring(0, 7)}`);
            outputChannel.appendLine(`Branch: ${branch}`);
            outputChannel.appendLine(`Previous uncommitted: ${lastUncommittedCount}, Current: ${currentUncommittedCount}`);
            outputChannel.appendLine(`Detection: ${wasLocalCommit ? 'Local Commit (Source Control)' : 'Pulled Changes (Sync/Pull)'}`);
            
            lastCommitHash = currentCommit;
            lastUncommittedCount = currentUncommittedCount;
            
            // Always trigger scan for both local commits and syncs
            if (wasLocalCommit) {
                vscode.window.showInformationMessage(`🔍 Security scan triggered for new commit on ${branch} branch`);
            } else {
                vscode.window.showInformationMessage(`🔄 Security scan triggered after sync/pull on ${branch} branch`);
            }
            
            // Delay slightly to allow git operations to complete
            setTimeout(() => {
                scanAndCreateMR(context, true);
            }, 1500);
        } else if (currentUncommittedCount !== lastUncommittedCount) {
            // Track uncommitted changes for better commit vs sync detection
            lastUncommittedCount = currentUncommittedCount;
        }
    });

    if (autoScanDisposable) {
        context.subscriptions.push(autoScanDisposable);
    }
}

// UPDATED: Main security scanning and MR creation function
async function scanAndCreateMR(context, isAutomatic = false) {
    try {
        outputChannel.appendLine('\n' + '='.repeat(80));
        outputChannel.appendLine(`[${new Date().toISOString()}] Starting security scan...`);
        outputChannel.appendLine(`Mode: ${isAutomatic ? 'Automatic' : 'Manual'}`);
        outputChannel.show(true);
        
        // Get configuration
        const config = vscode.workspace.getConfiguration('gitlabSecurityMr');
        const baseUrl = config.get('baseUrl', 'https://gitlab.com').replace(/\/$/, '');
        const defaultTarget = config.get('defaultTargetBranch', 'main');
        const severityLevels = config.get('severityLevels', ['critical', 'high', 'medium']);
        const createMROnFindings = config.get('createMROnFindings', true);

        outputChannel.appendLine(`GitLab URL: ${baseUrl}`);
        outputChannel.appendLine(`Target Branch: ${defaultTarget}`);
        outputChannel.appendLine(`Severity Levels: ${severityLevels.join(', ')}`);

        // Get stored token
        const token = await context.secrets.get('gitlabToken');
        if (!token) {
            outputChannel.appendLine('ERROR: GitLab token not found');
            const result = await vscode.window.showWarningMessage(
                'GitLab token not set. Required to create merge requests.',
                'Set Token'
            );
            if (result === 'Set Token') {
                await vscode.commands.executeCommand('gitlabSecurityMr.setToken');
            }
            return;
        }
        
        outputChannel.appendLine('GitLab token: Found ✓');
        outputChannel.appendLine(`Token length: ${token.length} characters`);
        outputChannel.appendLine(`Token prefix: ${token.substring(0, Math.min(10, token.length))}...`);
        
        // VALIDATION: Test token before proceeding
        outputChannel.appendLine(`\n${'='.repeat(80)}`);
        outputChannel.appendLine('VALIDATING GITLAB TOKEN');
        outputChannel.appendLine(`${'='.repeat(80)}`);
        outputChannel.appendLine(`Target GitLab URL: ${baseUrl}`);
        
        const tokenValidation = await validateGitLabToken(token, baseUrl);
        
        if (!tokenValidation.valid) {
            outputChannel.appendLine('\n❌ TOKEN VALIDATION FAILED');
            outputChannel.appendLine(`Error: ${tokenValidation.error}`);
            outputChannel.show(true);
            
            // Show error details
            const errorDetails = [
                `GitLab authentication failed!`,
                ``,
                `📍 GitLab URL: ${baseUrl}`,
                `🔑 Issue: ${tokenValidation.error}`,
                ``,
                `Common causes:`,
                `• Token was created for a different GitLab instance`,
                `• Token has expired`,
                `• Token lacks required "api" scope`,
                `• Token was revoked`,
                ``,
                `To fix:`,
                `1. Go to ${baseUrl}/-/user_settings/personal_access_tokens`,
                `2. Verify your token is valid and has "api" scope`,
                `3. Update the token in this extension if needed`
            ].join('\n');
            
            outputChannel.appendLine('\n' + errorDetails);
            
            // Prompt user to update token immediately
            const updateToken = await vscode.window.showErrorMessage(
                `GitLab Authentication Failed: ${tokenValidation.error}`,
                'Update Token',
                'View Details',
                'Cancel'
            );
            
            if (updateToken === 'Update Token') {
                await vscode.commands.executeCommand('gitlabSecurityMr.setToken');
                vscode.window.showInformationMessage('Token updated. Please try scanning again.');
            } else if (updateToken === 'View Details') {
                outputChannel.show(true);
            }
            
            return;
        }
        
        // Token is valid
        outputChannel.appendLine(`\n✓ TOKEN VALIDATION SUCCESSFUL`);
        outputChannel.appendLine(`Authenticated as: ${tokenValidation.user || 'Unknown user'}`);
        if (tokenValidation.warning) {
            outputChannel.appendLine(`WARNING: ${tokenValidation.warning}`);
            vscode.window.showWarningMessage(tokenValidation.warning);
        }
        outputChannel.appendLine(`${'='.repeat(80)}\n`);

        // Get Git repository information
        const gitExtension = vscode.extensions.getExtension('vscode.git');
        if (!gitExtension) {
            outputChannel.appendLine('ERROR: Git extension not found');
            vscode.window.showErrorMessage('Git extension not found.');
            return;
        }

        const git = gitExtension.exports.getAPI(1);
        const repo = git.repositories[0];

        if (!repo) {
            outputChannel.appendLine('ERROR: No Git repository found in workspace');
            vscode.window.showErrorMessage('No Git repository found in workspace.');
            return;
        }

        const branch = repo.state.HEAD?.name;
        if (!branch) {
            outputChannel.appendLine('ERROR: Could not determine current branch');
            vscode.window.showErrorMessage('Could not determine current branch.');
            return;
        }

        outputChannel.appendLine(`Current Branch: ${branch}`);
        outputChannel.appendLine(`Repository Root: ${repo.rootUri.fsPath}`);

        // UPDATED: Get changed files with diffs compared to target branch
        outputChannel.appendLine('\nFetching changed files with diffs compared to target branch...');
        const fileAnalysis = await getChangedFilesWithDiff(repo, defaultTarget);
        const changedFiles = fileAnalysis.files;
        const hasUncommittedChanges = fileAnalysis.hasUncommittedChanges;
        
        if (changedFiles.length === 0) {
            outputChannel.appendLine('No changes detected to scan.');
            vscode.window.showInformationMessage('No changes detected to scan.');
            return;
        }

        // CRITICAL: Check if changes are uncommitted - warn user about MR creation
        let skipMRCreation = false;
        if (hasUncommittedChanges) {
            outputChannel.appendLine('\n⚠️  WARNING: Detected uncommitted changes');
            outputChannel.appendLine('MR creation requires changes to be committed and pushed to GitLab');
            
            const userChoice = await vscode.window.showWarningMessage(
                '⚠️ You have uncommitted changes. These must be committed and pushed before creating an MR.',
                'Scan Only (No MR)',
                'Commit & Push First',
                'Cancel'
            );
            
            if (userChoice === 'Cancel') {
                outputChannel.appendLine('User cancelled scan');
                vscode.window.showInformationMessage('Scan cancelled');
                return;
            } else if (userChoice === 'Commit & Push First') {
                outputChannel.appendLine('User chose to commit and push first');
                vscode.window.showInformationMessage(
                    'Please commit and push your changes, then run the scan again.\n\n' +
                    '1. Stage your changes (Source Control)\n' +
                    '2. Commit with a message\n' +
                    '3. Push to GitLab\n' +
                    '4. Run scan again'
                );
                return;
            } else if (userChoice === 'Scan Only (No MR)') {
                outputChannel.appendLine('User chose to scan only (skip MR creation)');
                vscode.window.showInformationMessage('Scanning uncommitted changes (MR creation will be skipped)');
                skipMRCreation = true;
            }
        }

        outputChannel.appendLine(`\nFiles to scan (${changedFiles.length}):`);
        changedFiles.forEach((file, idx) => {
            outputChannel.appendLine(`  ${idx + 1}. ${file.path} (${file.content.length} bytes)`);
        });

        // UPDATED: Perform security scan using GitHub Copilot codebase knowledge
        outputChannel.appendLine('\n🔍 Starting Copilot security analysis...');
        vscode.window.showInformationMessage(`🔍 Scanning ${changedFiles.length} file(s) for security vulnerabilities using Copilot...`);
        const vulnerabilities = await scanForVulnerabilities(changedFiles, severityLevels, context);

        outputChannel.appendLine(`\nScan Results:`);
        outputChannel.appendLine(`Total vulnerabilities found: ${vulnerabilities.length}`);

        // Filter and categorize vulnerabilities
        const criticalVulns = vulnerabilities.filter(v => v.severity === 'critical');
        const highVulns = vulnerabilities.filter(v => v.severity === 'high');
        const mediumVulns = vulnerabilities.filter(v => v.severity === 'medium');

        const totalFindings = criticalVulns.length + highVulns.length + mediumVulns.length;

        outputChannel.appendLine(`  🔴 Critical: ${criticalVulns.length}`);
        outputChannel.appendLine(`  🟠 High: ${highVulns.length}`);
        outputChannel.appendLine(`  🟡 Medium: ${mediumVulns.length}`);

        if (totalFindings === 0) {
            outputChannel.appendLine('\n✓ No security vulnerabilities found!');
            vscode.window.showInformationMessage('✓ Security scan complete: No vulnerabilities found!');
            
            // Ask user if they want to proceed with MR creation
            const proceedAction = await vscode.window.showInformationMessage(
                'No security issues detected. Create MR for your changes?',
                'Create MR',
                'Cancel'
            );
            
            if (proceedAction !== 'Create MR') {
                outputChannel.appendLine('User chose not to create MR');
                return;
            }
            
            outputChannel.appendLine('User chose to create MR without security findings');
        } else {
            // Log detailed findings (only when vulnerabilities exist)
            outputChannel.appendLine('\nDetailed Findings:');
            vulnerabilities.forEach((vuln, idx) => {
                outputChannel.appendLine(`\n${idx + 1}. [${vuln.severity.toUpperCase()}] ${vuln.type}`);
                outputChannel.appendLine(`   File: ${vuln.file}:${vuln.line || '?'}`);
                outputChannel.appendLine(`   Description: ${vuln.description}`);
                outputChannel.appendLine(`   Recommendation: ${vuln.recommendation}`);
            });

            // UPDATED: Store vulnerabilities for potential fixing
            // Add unique IDs to each vulnerability for tracking
            lastScanVulnerabilities = vulnerabilities.map((vuln, idx) => ({
                ...vuln,
                _id: `${vuln.file}:${vuln.line || 0}:${vuln.type}:${idx}` // Unique identifier
            }));
            // Clear fixed vulnerabilities tracker for new scan
            fixedVulnerabilityIds.clear();
            outputChannel.appendLine(`Stored ${lastScanVulnerabilities.length} vulnerabilities with unique IDs`);

            // FIX #1: Show scan results as separate notifications
            const message = `🔍 Security Scan Complete!\n` +
                `🔴 Critical: ${criticalVulns.length}  🟠 High: ${highVulns.length}  🟡 Medium: ${mediumVulns.length}`;
            
            vscode.window.showWarningMessage(message);
            
            // Show View Details option
            const viewAction = await vscode.window.showInformationMessage(
                'View vulnerability details?',
                'View Details',
                'Skip'
            );

            if (viewAction === 'View Details') {
                showVulnerabilityDetails(vulnerabilities);
            }

            // Show Fix Issues option
            const fixAction = await vscode.window.showInformationMessage(
                'Fix vulnerabilities using Copilot?',
                'Fix Issues',
                'Skip'
            );

            if (fixAction === 'Fix Issues') {
                await fixIssuesUsingCopilot(context);
                return;
            }
        }

        // Check if MR creation should be skipped (uncommitted changes)
        if (skipMRCreation) {
            outputChannel.appendLine('\n⚠️  Skipping MR creation - changes are not committed/pushed');
            vscode.window.showInformationMessage(
                '✓ Security scan complete. Commit and push your changes to create an MR.'
            );
            return;
        }

        // CRITICAL: Check if branch is published to remote (has upstream tracking)
        outputChannel.appendLine('\n--- Checking Branch Publication Status ---');
        const branchStatus = await checkBranchPublicationStatus(repo, branch);
        
        if (!branchStatus.isPublished) {
            outputChannel.appendLine('\n⚠️  WARNING: Branch is not published to GitLab');
            outputChannel.appendLine(`Branch ${branch} exists locally but not on remote`);
            
            const publishChoice = await vscode.window.showWarningMessage(
                `⚠️ Branch '${branch}' is not published to GitLab yet.\n\nWould you like to publish it now?`,
                'Publish Branch',
                'Cancel'
            );
            
            if (publishChoice !== 'Publish Branch') {
                outputChannel.appendLine('User cancelled - branch not published');
                vscode.window.showInformationMessage(
                    `To create an MR, publish your branch first:\n\n` +
                    `1. Click "Publish Branch" in Source Control tab, OR\n` +
                    `2. Run: git push -u origin ${branch}`
                );
                return;
            }
            
            // Publish the branch
            outputChannel.appendLine(`\nPublishing branch ${branch} to GitLab...`);
            vscode.window.showInformationMessage(`📤 Publishing branch ${branch} to GitLab...`);
            
            const publishResult = await publishBranchToRemote(repo, branch);
            
            if (!publishResult.success) {
                outputChannel.appendLine(`\n❌ Failed to publish branch: ${publishResult.error}`);
                vscode.window.showErrorMessage(
                    `Failed to publish branch: ${publishResult.error}\n\n` +
                    `Please publish manually:\ngit push -u origin ${branch}`
                );
                outputChannel.show(true);
                return;
            }
            
            outputChannel.appendLine(`✓ Branch ${branch} published successfully`);
            vscode.window.showInformationMessage(`✓ Branch ${branch} published to GitLab`);
        } else {
            outputChannel.appendLine(`✓ Branch ${branch} is already published to remote`);

            // AUTO-SYNC: Push any local commits that have not yet been synced to remote.
            // This eliminates the "Sync Changes" button and ensures the MR reflects
            // the latest commit (including post-fix commits).
            outputChannel.appendLine('\n--- Auto-Syncing Unpushed Commits ---');
            const syncResult = await pushUnpushedCommits(repo, branch);

            if (syncResult.error) {
                // Push failed — warn the user but don't block MR creation entirely.
                // The remote diff check below will catch truly identical branches.
                outputChannel.appendLine(`⚠️  Auto-sync warning: ${syncResult.error}`);
                const syncChoice = await vscode.window.showWarningMessage(
                    `⚠️ Could not auto-push commits to GitLab: ${syncResult.error}\n\nThe MR may not reflect your latest changes.`,
                    'Continue Anyway',
                    'Cancel'
                );
                if (syncChoice !== 'Continue Anyway') {
                    outputChannel.appendLine('User cancelled after sync failure');
                    return;
                }
            }
        }

        // CRITICAL: Check if remote branches actually differ before creating MR
        outputChannel.appendLine('\n--- Validating Remote Branch Differences ---');
        const branchDiff = await checkRemoteBranchDifferences(repo, branch, defaultTarget);
        
        if (!branchDiff.hasDifferences) {
            outputChannel.appendLine('\n❌ CRITICAL: Remote branches are identical!');
            outputChannel.appendLine(`Branch ${branch} and ${defaultTarget} have the same content on GitLab`);
            outputChannel.appendLine(`Reason: ${branchDiff.reason}`);
            
            const errorMessage = branchDiff.reason === 'branches_identical' 
                ? `Cannot create MR: ${branch} and ${defaultTarget} branches are identical on GitLab.\n\n` +
                  `This usually happens when:\n` +
                  `• Changes were already merged to ${defaultTarget}\n` +
                  `• Both branches point to the same commit\n` +
                  `• No new commits on ${branch}\n\n` +
                  `Please make new changes on ${branch} before creating an MR.`
                : `Cannot create MR: ${branchDiff.reason}`;
            
            vscode.window.showErrorMessage(errorMessage);
            outputChannel.show(true);
            return;
        }
        
        outputChannel.appendLine(`✓ Branch validation passed: ${branchDiff.commitsAhead} commit(s) ahead of ${defaultTarget}`);

        // FIX #3: Make MR creation mandatory (no skip option)
        if (!createMROnFindings && isAutomatic) {
            vscode.window.showInformationMessage('Auto MR creation disabled. Run command manually to create MR.');
            return;
        }

        // Show mandatory Create MR notification
        if (totalFindings > 0) {
            vscode.window.showInformationMessage(
                `Ready to create/update GitLab MR with ${totalFindings} security finding(s)`
            );
        } else {
            vscode.window.showInformationMessage(
                'Ready to create/update GitLab MR for your changes'
            );
        }

        // UPDATED: Create MR with or without security findings
        outputChannel.appendLine('\n--- Creating GitLab MR ---');
        const remote = repo.state.remotes[0];
        if (!remote || !remote.fetchUrl) {
            outputChannel.appendLine('ERROR: Could not determine remote URL');
            vscode.window.showErrorMessage('Could not determine remote URL.');
            return;
        }

        outputChannel.appendLine(`Remote URL: ${remote.fetchUrl}`);

        const projectPath = extractProjectPath(remote.fetchUrl, baseUrl);
        if (!projectPath) {
            outputChannel.appendLine('ERROR: Unable to parse GitLab project path from remote');
            vscode.window.showErrorMessage('Unable to parse GitLab project path from remote.');
            return;
        }

        outputChannel.appendLine(`Project Path: ${projectPath}`);

        // FIX #4: Use URL encoding for project path (handles namespaces)
        const encodedProject = encodeURIComponent(projectPath);
        outputChannel.appendLine(`Encoded Project: ${encodedProject}`);
        const client = axios.create({
            baseURL: `${baseUrl}/api/v4`,
            headers: { 'PRIVATE-TOKEN': token }
        });

        // FIX ISSUE #2: Robust MR existence check with proper error handling
        outputChannel.appendLine('\nChecking for existing MR...');
        let existing;
        try {
            existing = await client.get(
                `/projects/${encodedProject}/merge_requests`,
                {
                    params: {
                        source_branch: branch,
                        state: 'opened'
                    }
                }
            );
            
            // Validate response structure
            outputChannel.appendLine('API Response status: ' + existing.status);
            outputChannel.appendLine('Response headers content-type: ' + (existing.headers['content-type'] || 'unknown'));
            
            // Check if response is actually JSON (not HTML error page)
            const contentType = existing.headers['content-type'] || '';
            if (!contentType.includes('application/json')) {
                outputChannel.appendLine('ERROR: GitLab API returned non-JSON response');
                outputChannel.appendLine('Content-Type: ' + contentType);
                outputChannel.appendLine('Response body (first 500 chars): ' + JSON.stringify(existing.data).substring(0, 500));
                vscode.window.showErrorMessage('GitLab API error: Expected JSON response but got ' + contentType);
                return;
            }
            
            // Validate data structure
            if (typeof existing.data === 'string') {
                outputChannel.appendLine('ERROR: Response data is a string, not an array/object');
                outputChannel.appendLine('Data: ' + existing.data);
                vscode.window.showErrorMessage('GitLab API returned unexpected data format (string instead of array)');
                return;
            }
            
            if (!Array.isArray(existing.data)) {
                outputChannel.appendLine('ERROR: Response data is not an array');
                outputChannel.appendLine('Data type: ' + typeof existing.data);
                outputChannel.appendLine('Data: ' + JSON.stringify(existing.data, null, 2));
                vscode.window.showErrorMessage('GitLab API returned unexpected data structure');
                return;
            }
            
            outputChannel.appendLine(`Found ${existing.data.length} existing MR(s) for branch ${branch}`);
            
        } catch (apiError) {
            outputChannel.appendLine('ERROR calling GitLab API for MR check');
            outputChannel.appendLine('Error message: ' + apiError.message);
            
            if (apiError.response) {
                outputChannel.appendLine('Response status: ' + apiError.response.status);
                outputChannel.appendLine('Response statusText: ' + apiError.response.statusText);
                outputChannel.appendLine('Response headers: ' + JSON.stringify(apiError.response.headers, null, 2));
                
                const responseStr = typeof apiError.response.data === 'string' 
                    ? apiError.response.data 
                    : JSON.stringify(apiError.response.data);
                outputChannel.appendLine('Response body (first 1000 chars): ' + responseStr.substring(0, 1000));
                
                // Handle specific error codes
                if (apiError.response.status === 401) {
                    outputChannel.appendLine('\n❌ AUTHENTICATION ERROR (401)');
                    outputChannel.appendLine('This usually means:');
                    outputChannel.appendLine('  1. Token has expired since validation');
                    outputChannel.appendLine('  2. Token was revoked');
                    outputChannel.appendLine('  3. GitLab instance URL mismatch');
                    outputChannel.appendLine(`\nCurrent baseUrl: ${baseUrl}`);
                    outputChannel.appendLine('Ensure your token was created for this GitLab instance.');
                    
                    // Prompt to update token immediately
                    const updateToken = await vscode.window.showErrorMessage(
                        `GitLab Authentication Failed (401): Token invalid or expired for ${baseUrl}`,
                        'Update Token',
                        'Check Settings',
                        'Cancel'
                    );
                    
                    if (updateToken === 'Update Token') {
                        await vscode.commands.executeCommand('gitlabSecurityMr.setToken');
                    } else if (updateToken === 'Check Settings') {
                        vscode.window.showInformationMessage(
                            `Current GitLab URL: ${baseUrl}\n\nVerify this matches your token's GitLab instance.\n\nTo change: Open settings and search for "gitlabSecurityMr.baseUrl"`
                        );
                    }
                } else if (apiError.response.status === 404) {
                    vscode.window.showErrorMessage('GitLab project not found. Check project path and permissions.');
                } else if (apiError.response.status === 403) {
                    vscode.window.showErrorMessage('GitLab access forbidden. Token may lack required permissions (api scope).');
                } else {
                    vscode.window.showErrorMessage(`GitLab API error: ${apiError.response.status} ${apiError.response.statusText}`);
                }
            } else if (apiError.request) {
                outputChannel.appendLine('No response received from GitLab');
                outputChannel.appendLine('Request: ' + JSON.stringify(apiError.request, null, 2));
                vscode.window.showErrorMessage('No response from GitLab. Check network connection and base URL.');
            } else {
                outputChannel.appendLine('Error setting up request: ' + apiError.message);
                vscode.window.showErrorMessage('Failed to create GitLab API request: ' + apiError.message);
            }
            return;
        }

        let mrUrl;
        if (existing.data && existing.data.length > 0) {
            // FIX #1: Update existing MR - keep original title, only update description
            const existingMR = existing.data[0];
            
            // Validate MR object structure
            if (!existingMR || typeof existingMR !== 'object') {
                outputChannel.appendLine('ERROR: First MR element is not a valid object');
                outputChannel.appendLine('Type: ' + typeof existingMR);
                outputChannel.appendLine('Value: ' + JSON.stringify(existingMR, null, 2));
                vscode.window.showErrorMessage('GitLab returned invalid MR data');
                return;
            }
            
            const mrIid = existingMR.iid;
            const existingTitle = existingMR.title; // Preserve existing title
            
            if (!mrIid) {
                outputChannel.appendLine('ERROR: MR IID not found in response');
                outputChannel.appendLine('Available fields: ' + Object.keys(existingMR).join(', '));
                outputChannel.appendLine('Full MR object: ' + JSON.stringify(existingMR, null, 2));
                vscode.window.showErrorMessage('Could not get MR IID from GitLab response');
                return;
            }
            
            outputChannel.appendLine(`Found existing MR !${mrIid}: "${existingTitle}"`);
            outputChannel.appendLine(`Preserving original title and user description, updating security findings...`);
            
            // Extract existing user description (preserve it)
            const existingDescription = existingMR.description || '';
            const userDescription = extractUserDescription(existingDescription);
            outputChannel.appendLine(`Extracted user description: ${userDescription.length} chars`);
            
            // Generate description based on whether there are vulnerabilities
            let description;
            if (totalFindings > 0) {
                // Generate new security findings
                const securityFindings = generateMRDescription(vulnerabilities, criticalVulns, highVulns, mediumVulns);
                // Combine preserved user description with new security findings
                description = combineDescriptions(userDescription, securityFindings);
            } else {
                // No vulnerabilities - just use user description or add clean scan message
                const scanDate = new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
                const cleanScanNote = `\n\n---\nA security scan was run on ${scanDate} using GitHub Copilot. No vulnerabilities were found in the changed files.\n`;
                if (userDescription.trim().length > 0) {
                    description = userDescription + cleanScanNote;
                } else {
                    description = `A security scan was run on ${scanDate} using GitHub Copilot. No vulnerabilities were found in the changed files.\n`;
                }
            }
            
            try {
                // FIX #1: Only update description, don't touch the title
                await client.put(
                    `/projects/${encodedProject}/merge_requests/${mrIid}`,
                    { description }
                );
            } catch (updateError) {
                outputChannel.appendLine(`ERROR updating MR: ${updateError.message}`);
                if (updateError.response) {
                    outputChannel.appendLine(`Response status: ${updateError.response.status}`);
                    outputChannel.appendLine(`Response data: ${JSON.stringify(updateError.response.data, null, 2)}`);
                }
                throw updateError;
            }
            
            mrUrl = existing.data[0].web_url;
            outputChannel.appendLine(`✓ Updated MR: ${mrUrl}`);
            if (totalFindings > 0) {
                vscode.window.showInformationMessage(`✓ Updated MR "${existingTitle}" with latest security findings`);
            } else {
                vscode.window.showInformationMessage(`✓ Updated MR "${existingTitle}" - no security issues detected`);
            }
        } else {
            // FIX #1: Create new MR - let user provide custom title
            outputChannel.appendLine('No existing MR found, creating new one...');
            
            // Ask user for MR title (adjust default based on whether there are security findings)
            const defaultTitle = totalFindings > 0 
                ? `Security Review: ${branch} → ${defaultTarget}` 
                : `Merge ${branch} into ${defaultTarget}`;
            const titlePrompt = totalFindings > 0
                ? 'Enter a title for the Merge Request'
                : 'Enter a title for the Merge Request (no security issues detected)';
            const userTitle = await vscode.window.showInputBox({
                prompt: titlePrompt,
                value: defaultTitle,
                placeHolder: 'e.g., Fix security vulnerabilities in authentication module',
                ignoreFocusOut: true,
                validateInput: (value) => {
                    if (!value || value.trim().length === 0) {
                        return 'Title cannot be empty';
                    }
                    if (value.trim().length < 5) {
                        return 'Title must be at least 5 characters';
                    }
                    return null;
                }
            });
            
            if (!userTitle) {
                outputChannel.appendLine('User cancelled MR creation (no title provided)');
                vscode.window.showWarningMessage('MR creation cancelled - title required');
                return;
            }
            
            const title = userTitle.trim();
            outputChannel.appendLine(`User provided title: "${title}"`);
            
            // Ask user for MR description (optional)
            const userDescription = await vscode.window.showInputBox({
                prompt: 'Enter a description for your code changes (optional, press Enter to skip)',
                placeHolder: 'e.g., Refactored authentication module to use JWT tokens',
                ignoreFocusOut: true,
                value: '', // Default empty
                validateInput: null // No validation, can be empty
            });
            
            // User can cancel or leave empty
            const userDesc = userDescription !== undefined ? userDescription.trim() : '';
            if (userDesc.length > 0) {
                outputChannel.appendLine(`User provided description: "${userDesc}" (${userDesc.length} chars)`);
            } else {
                outputChannel.appendLine('User skipped description');
            }
            
            // Generate description based on whether there are vulnerabilities
            let description;
            if (totalFindings > 0) {
                // Generate security findings
                const securityFindings = generateMRDescription(vulnerabilities, criticalVulns, highVulns, mediumVulns);
                // Combine user description with security findings
                description = combineDescriptions(userDesc, securityFindings);
            } else {
                // No vulnerabilities - just use user description or add clean scan message
                const scanDate = new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
                const cleanScanNote = `\n\n---\nA security scan was run on ${scanDate} using GitHub Copilot. No vulnerabilities were found in the changed files.\n`;
                if (userDesc.length > 0) {
                    description = userDesc + cleanScanNote;
                } else {
                    description = `A security scan was run on ${scanDate} using GitHub Copilot. No vulnerabilities were found in the changed files.\n`;
                }
            }

            try {
                const response = await client.post(
                    `/projects/${encodedProject}/merge_requests`,
                    {
                        source_branch: branch,
                        target_branch: defaultTarget,
                        title,
                        description
                    }
                );

                // Validate response data
                if (!response.data || !response.data.web_url) {
                    outputChannel.appendLine('ERROR: Invalid response from GitLab API');
                    outputChannel.appendLine('Response: ' + JSON.stringify(response.data, null, 2));
                    vscode.window.showErrorMessage('Failed to create MR: Invalid response from GitLab');
                    return;
                }

                mrUrl = response.data.web_url;
                const createdIid = response.data.iid;
                outputChannel.appendLine(`✓ Created MR !${createdIid}: ${mrUrl}`);
                if (totalFindings > 0) {
                    vscode.window.showInformationMessage(`✓ Created MR "${title}" with security findings`);
                } else {
                    vscode.window.showInformationMessage(`✓ Created MR "${title}" - no security issues detected`);
                }
            } catch (createError) {
                outputChannel.appendLine(`ERROR creating MR: ${createError.message}`);
                if (createError.response) {
                    outputChannel.appendLine(`Response status: ${createError.response.status}`);
                    outputChannel.appendLine(`Response data: ${JSON.stringify(createError.response.data, null, 2)}`);
                    
                    // Handle specific error cases
                    if (createError.response.status === 409) {
                        vscode.window.showErrorMessage('Cannot create MR: A merge request already exists for this branch');
                    } else if (createError.response.status === 400) {
                        vscode.window.showErrorMessage('Cannot create MR: Invalid branch or target branch');
                    } else {
                        vscode.window.showErrorMessage(`Failed to create MR: ${createError.response.status}`);
                    }
                } else {
                    vscode.window.showErrorMessage(`Failed to create MR: ${createError.message}`);
                }
                return;
            }
        }

        // Open MR in browser
        const openMRMessage = totalFindings > 0 
            ? `MR ready with ${totalFindings} security finding(s)` 
            : 'MR ready (no security issues detected)';
        const openMR = await vscode.window.showInformationMessage(
            openMRMessage,
            'Open MR'
        );

        if (openMR === 'Open MR') {
            vscode.env.openExternal(vscode.Uri.parse(mrUrl));
        }

    } catch (error) {
        outputChannel.appendLine('\n' + '='.repeat(80));
        outputChannel.appendLine('ERROR occurred during scan:');
        outputChannel.appendLine(`Error: ${error.message}`);
        outputChannel.appendLine(`Stack: ${error.stack}`);
        outputChannel.show(true);
        
        console.error('Error in scanAndCreateMR:', error);
        if (error.response) {
            outputChannel.appendLine(`GitLab API Error ${error.response.status}:`);
            outputChannel.appendLine(JSON.stringify(error.response.data, null, 2));
            vscode.window.showErrorMessage(
                `GitLab Error ${error.response.status}: ${JSON.stringify(error.response.data)}`
            );
        } else {
            vscode.window.showErrorMessage(`Error: ${error.message}`);
        }
    }
}

// UPDATED: Get list of changed files WITH DIFFS compared to target branch
// FIX #2: Now compares against target branch (main) to get ALL changes, not just last commit
// Returns: { files: [], hasUncommittedChanges: boolean }
async function getChangedFilesWithDiff(repo, targetBranch = 'main') {
    const changedFiles = [];
    let hasUncommittedChanges = false;
    
    try {
        const workspaceRoot = repo.rootUri.fsPath;
        const cp = require('child_process');
        const currentBranch = repo.state.HEAD?.name;
        
        outputChannel.appendLine(`Comparing ${currentBranch} against ${targetBranch}`);
        
        // First, check for uncommitted changes (for manual scans before commit)
        const workingTreeChanges = repo.state.workingTreeChanges || [];
        const indexChanges = repo.state.indexChanges || [];
        const uncommittedChanges = [...workingTreeChanges, ...indexChanges];
        
        console.log(`Found ${uncommittedChanges.length} uncommitted changes`);
        outputChannel.appendLine(`Found ${uncommittedChanges.length} uncommitted changes`);
        
        // Get uncommitted files with their full content (no commit yet to diff against)
        for (const change of uncommittedChanges) {
            if (change.uri && change.uri.fsPath) {
                const relativePath = change.uri.fsPath.replace(workspaceRoot, '').replace(/^[\\\/]/, '');
                if (isSourceCodeFile(relativePath)) {
                    try {
                        const content = await vscode.workspace.fs.readFile(change.uri);
                        changedFiles.push({
                            path: relativePath,
                            content: content.toString(),
                            diff: null, // No diff for uncommitted changes
                            isFullContent: true,
                            uri: change.uri,
                            isUncommitted: true
                        });
                        hasUncommittedChanges = true;
                        outputChannel.appendLine(`Added uncommitted file: ${relativePath}`);
                    } catch (err) {
                        outputChannel.appendLine(`Error reading uncommitted file ${relativePath}: ${err.message}`);
                    }
                }
            }
        }
        
        // FIX #2: If no uncommitted changes, compare current branch against target branch
        // This gets ALL changes in the feature branch, not just the last commit
        if (changedFiles.length === 0) {
            outputChannel.appendLine(`No uncommitted changes, comparing ${currentBranch} against ${targetBranch}...`);
            
            // Check if we're on the target branch
            if (currentBranch === targetBranch) {
                outputChannel.appendLine(`Currently on target branch (${targetBranch}), checking last commit only`);
                // If on target branch, just check the last commit
                try {
                    const headCommit = repo.state.HEAD?.commit;
                    if (headCommit) {
                        outputChannel.appendLine(`Analyzing last commit: ${headCommit.substring(0, 7)}`);
                        
                        const fileListCommand = `git diff-tree --no-commit-id --name-only -r HEAD`;
                        const fileList = await new Promise((resolve, reject) => {
                            cp.exec(fileListCommand, { cwd: workspaceRoot }, (error, stdout) => {
                                if (error) reject(error);
                                else resolve(stdout);
                            });
                        });
                        
                        const files = fileList.trim().split('\n').filter(line => line.trim().length > 0);
                        outputChannel.appendLine(`Found ${files.length} files in last commit`);
                        
                        for (const filePath of files) {
                            if (isSourceCodeFile(filePath)) {
                                try {
                                    const diffCommand = `git show HEAD -- "${filePath}"`;
                                    const diffOutput = await new Promise((resolve, reject) => {
                                        cp.exec(diffCommand, { cwd: workspaceRoot, maxBuffer: 1024 * 1024 * 10 }, (error, stdout) => {
                                            if (error) reject(error);
                                            else resolve(stdout);
                                        });
                                    });
                                    
                                    const diffLines = parseDiffOutput(diffOutput);
                                    
                                    if (diffLines.length > 0) {
                                        const normalizedPath = filePath.replace(/\//g, '\\\\');
                                        const fullPath = `${workspaceRoot}\\${normalizedPath}`;
                                        const fileUri = vscode.Uri.file(fullPath);
                                        
                                        let fullContent = '';
                                        try {
                                            const content = await vscode.workspace.fs.readFile(fileUri);
                                            fullContent = content.toString();
                                        } catch {
                                            continue;
                                        }
                                        
                                        changedFiles.push({
                                            path: filePath,
                                            content: fullContent,
                                            diff: diffLines,
                                            isFullContent: false,
                                            uri: fileUri
                                        });
                                        outputChannel.appendLine(`Added file with ${diffLines.length} changed lines: ${filePath}`);
                                    }
                                } catch (err) {
                                    outputChannel.appendLine(`Error getting diff for ${filePath}: ${err.message}`);
                                }
                            }
                        }
                    }
                } catch (err) {
                    outputChannel.appendLine(`Error analyzing last commit: ${err.message}`);
                }
            } else {
                // FIX #2: On feature branch - compare ALL changes against target branch
                try {
                    // Check if target branch exists locally
                    const branchCheckCommand = `git rev-parse --verify ${targetBranch}`;
                    try {
                        await new Promise((resolve, reject) => {
                            cp.exec(branchCheckCommand, { cwd: workspaceRoot }, (error, stdout) => {
                                if (error) reject(error);
                                else resolve(stdout);
                            });
                        });
                    } catch {
                        outputChannel.appendLine(`WARNING: Target branch '${targetBranch}' not found locally. Trying origin/${targetBranch}`);
                        targetBranch = `origin/${targetBranch}`;
                    }
                    
                    // Get list of changed files compared to target branch
                    const fileListCommand = `git diff --name-only ${targetBranch}...HEAD`;
                    const fileList = await new Promise((resolve, reject) => {
                        cp.exec(fileListCommand, { cwd: workspaceRoot }, (error, stdout) => {
                            if (error) reject(error);
                            else resolve(stdout);
                        });
                    });
                    
                    const files = fileList.trim().split('\n').filter(line => line.trim().length > 0);
                    outputChannel.appendLine(`Found ${files.length} files changed compared to ${targetBranch}`);
                    
                    // Get DIFF for each file (all changes in feature branch vs target)
                    for (const filePath of files) {
                        if (isSourceCodeFile(filePath)) {
                            try {
                                // Get diff of this file between target branch and current branch
                                const diffCommand = `git diff ${targetBranch}...HEAD -- "${filePath}"`;
                                const diffOutput = await new Promise((resolve, reject) => {
                                    cp.exec(diffCommand, { cwd: workspaceRoot, maxBuffer: 1024 * 1024 * 10 }, (error, stdout) => {
                                        if (error) reject(error);
                                        else resolve(stdout);
                                    });
                                });
                                
                                // Parse the diff to extract only added/modified lines
                                const diffLines = parseDiffOutput(diffOutput);
                                
                                if (diffLines.length > 0) {
                                    // Get full content for context
                                    const normalizedPath = filePath.replace(/\//g, '\\');
                                    const fullPath = `${workspaceRoot}\\${normalizedPath}`;
                                    const fileUri = vscode.Uri.file(fullPath);
                                    
                                    let fullContent = '';
                                    try {
                                        const content = await vscode.workspace.fs.readFile(fileUri);
                                        fullContent = content.toString();
                                    } catch {
                                        continue;
                                    }
                                    
                                    changedFiles.push({
                                        path: filePath,
                                        content: fullContent,
                                        diff: diffLines,
                                        isFullContent: false,
                                        uri: fileUri
                                    });
                                    outputChannel.appendLine(`Added file with ${diffLines.length} changed lines: ${filePath}`);
                                }
                            } catch (err) {
                                outputChannel.appendLine(`Error getting diff for ${filePath}: ${err.message}`);
                            }
                        }
                    }
                } catch (err) {
                    outputChannel.appendLine(`Error comparing against ${targetBranch}: ${err.message}`);
                }
            }
        }

        // CRLF LINE ENDING CHECK: Validate line endings before proceeding
        if (changedFiles.length > 0) {
            outputChannel.appendLine('\n--- Checking Line Endings (CRLF) ---');
            const filesWithCRLF = [];
            
            for (const file of changedFiles) {
                const lineEndingInfo = checkLineEndings(file.content);
                if (lineEndingInfo.hasCRLF) {
                    filesWithCRLF.push({ ...file, lineEndingInfo });
                    outputChannel.appendLine(`⚠️  ${file.path}: ${lineEndingInfo.isMixed ? 'Mixed CRLF/LF' : 'CRLF only'} (${lineEndingInfo.crlfCount} CRLF, ${lineEndingInfo.lfCount} LF)`);
                }
            }

            if (filesWithCRLF.length > 0) {
                outputChannel.appendLine(`\n⚠️  Found ${filesWithCRLF.length} file(s) with CRLF line endings`);
                outputChannel.appendLine('CRLF line endings can cause issues in cross-platform development and Git diffs.');
                
                const crlfChoice = await vscode.window.showWarningMessage(
                    `⚠️ Line Ending Issues Detected\n\n${filesWithCRLF.length} file(s) contain CRLF (Windows) line endings.\n\nThis can cause problems with Git diffs and cross-platform compatibility.`,
                    'Normalize to LF',
                    'Continue Anyway',
                    'Cancel'
                );

                if (crlfChoice === 'Cancel') {
                    outputChannel.appendLine('User cancelled due to CRLF issues');
                    throw new Error('Scan cancelled: CRLF line ending issues detected');
                } else if (crlfChoice === 'Normalize to LF') {
                    outputChannel.appendLine('\nNormalizing line endings to LF...');
                    
                    for (const fileWithCRLF of filesWithCRLF) {
                        if (fileWithCRLF.isUncommitted && fileWithCRLF.uri) {
                            try {
                                const normalized = await normalizeLineEndingsInFile(fileWithCRLF.uri);
                                if (normalized) {
                                    // Update the content in changedFiles array
                                    const fileIndex = changedFiles.findIndex(f => f.path === fileWithCRLF.path);
                                    if (fileIndex >= 0) {
                                        changedFiles[fileIndex].content = normalized;
                                    }
                                    outputChannel.appendLine(`✓ Normalized: ${fileWithCRLF.path}`);
                                }
                            } catch (err) {
                                outputChannel.appendLine(`❌ Failed to normalize ${fileWithCRLF.path}: ${err.message}`);
                            }
                        } else {
                            outputChannel.appendLine(`⚠️  Cannot normalize committed file: ${fileWithCRLF.path} (already committed)`);
                        }
                    }
                    
                    vscode.window.showInformationMessage(
                        `✓ Normalized ${filesWithCRLF.filter(f => f.isUncommitted).length} file(s) to LF line endings. Please stage and commit the changes.`
                    );
                } else {
                    outputChannel.appendLine('User chose to continue with CRLF issues');
                }
            } else {
                outputChannel.appendLine('✓ All files have consistent LF line endings');
            }
        }
        
        outputChannel.appendLine(`\nTotal files to scan: ${changedFiles.length}`);
        outputChannel.appendLine(`Has uncommitted changes: ${hasUncommittedChanges}`);
        return { files: changedFiles, hasUncommittedChanges };
        
    } catch (error) {
        outputChannel.appendLine(`Error getting changed files: ${error.message}`);
        return { files: [], hasUncommittedChanges: false };
    }
}

// Helper: Check line endings in file content
// Returns: { hasCRLF, hasLF, isMixed, crlfCount, lfCount }
function checkLineEndings(content) {
    const crlfMatches = content.match(/\r\n/g);
    const lfOnlyMatches = content.match(/(?<!\r)\n/g);
    
    const crlfCount = crlfMatches ? crlfMatches.length : 0;
    const lfCount = lfOnlyMatches ? lfOnlyMatches.length : 0;
    
    return {
        hasCRLF: crlfCount > 0,
        hasLF: lfCount > 0,
        isMixed: crlfCount > 0 && lfCount > 0,
        crlfCount,
        lfCount
    };
}

// Helper: Normalize CRLF to LF in a file
// Returns: normalized content string, or null if failed
async function normalizeLineEndingsInFile(fileUri) {
    try {
        const content = await vscode.workspace.fs.readFile(fileUri);
        const contentStr = content.toString();
        
        // Convert all CRLF to LF
        const normalized = contentStr.replace(/\r\n/g, '\n');
        
        // Write back to file
        await vscode.workspace.fs.writeFile(fileUri, Buffer.from(normalized, 'utf8'));
        
        return normalized;
    } catch (error) {
        outputChannel.appendLine(`Error normalizing line endings: ${error.message}`);
        return null;
    }
}

// Helper: Check if current branch is published to remote (has upstream tracking)
async function checkBranchPublicationStatus(repo, branchName) {
    const cp = require('child_process');
    const workspaceRoot = repo.rootUri.fsPath;
    
    outputChannel.appendLine(`Checking if branch ${branchName} is published to remote...`);
    
    try {
        // Check if branch has upstream tracking (remote branch)
        const upstreamCheck = await new Promise((resolve) => {
            cp.exec(
                `git rev-parse --abbrev-ref ${branchName}@{upstream}`,
                { cwd: workspaceRoot },
                (error, stdout) => {
                    if (error) {
                        // No upstream means branch is not published
                        outputChannel.appendLine(`Branch has no upstream tracking`);
                        resolve(false);
                    } else {
                        const upstream = stdout.trim();
                        outputChannel.appendLine(`Branch tracks: ${upstream}`);
                        resolve(true);
                    }
                }
            );
        });
        
        return {
            isPublished: upstreamCheck,
            reason: upstreamCheck ? 'has_upstream' : 'no_upstream'
        };
        
    } catch (error) {
        outputChannel.appendLine(`Error checking branch status: ${error.message}`);
        return {
            isPublished: false,
            reason: 'error_checking'
        };
    }
}

// Helper: Publish branch to remote (git push -u origin branch)
async function publishBranchToRemote(repo, branchName) {
    const cp = require('child_process');
    const workspaceRoot = repo.rootUri.fsPath;
    
    outputChannel.appendLine(`Executing: git push -u origin ${branchName}`);
    
    try {
        const result = await new Promise((resolve, reject) => {
            cp.exec(
                `git push -u origin ${branchName}`,
                { cwd: workspaceRoot, maxBuffer: 1024 * 1024 * 10 },
                (error, stdout, stderr) => {
                    outputChannel.appendLine('Push output:');
                    if (stdout) outputChannel.appendLine(stdout);
                    if (stderr) outputChannel.appendLine(stderr);
                    
                    if (error) {
                        outputChannel.appendLine(`Push error: ${error.message}`);
                        reject(error);
                    } else {
                        resolve({ stdout, stderr });
                    }
                }
            );
        });
        
        outputChannel.appendLine(`✓ Push completed successfully`);
        return {
            success: true,
            output: result.stdout
        };
        
    } catch (error) {
        outputChannel.appendLine(`❌ Push failed: ${error.message}`);
        
        // Parse common error messages
        let errorMessage = error.message;
        if (errorMessage.includes('Authentication failed')) {
            errorMessage = 'Authentication failed. Check your Git credentials for GitLab.';
        } else if (errorMessage.includes('Permission denied')) {
            errorMessage = 'Permission denied. Verify you have push access to this repository.';
        } else if (errorMessage.includes('Could not resolve host')) {
            errorMessage = 'Network error. Check your internet connection.';
        }
        
        return {
            success: false,
            error: errorMessage
        };
    }
}

// Helper: Detect and push any local commits that have not yet been synced to remote.
// This ensures the remote branch is always in sync before MR creation / remote diff checks.
// Returns: { pushed: bool, commitsCount: number, skipped: bool, error?: string }
async function pushUnpushedCommits(repo, branchName) {
    const cp = require('child_process');
    const workspaceRoot = repo.rootUri.fsPath;

    outputChannel.appendLine(`\nChecking for unpushed commits on branch '${branchName}'...`);

    try {
        // Count commits that are local but not yet on origin
        const unpushedCount = await new Promise((resolve) => {
            cp.exec(
                `git rev-list HEAD ^origin/${branchName} --count`,
                { cwd: workspaceRoot },
                (error, stdout) => {
                    if (error) {
                        outputChannel.appendLine(`Could not count unpushed commits: ${error.message}`);
                        resolve(0);
                    } else {
                        const count = parseInt(stdout.trim(), 10);
                        resolve(isNaN(count) ? 0 : count);
                    }
                }
            );
        });

        outputChannel.appendLine(`Unpushed commits on ${branchName}: ${unpushedCount}`);

        if (unpushedCount === 0) {
            outputChannel.appendLine('✓ Branch is already in sync with remote — no push needed');
            return { pushed: false, commitsCount: 0, skipped: true };
        }

        outputChannel.appendLine(`📤 Auto-pushing ${unpushedCount} unpushed commit(s) to origin/${branchName}...`);
        vscode.window.showInformationMessage(`📤 Syncing ${unpushedCount} commit(s) to GitLab...`);

        await new Promise((resolve, reject) => {
            cp.exec(
                `git push origin ${branchName}`,
                { cwd: workspaceRoot, maxBuffer: 1024 * 1024 * 10 },
                (error, stdout, stderr) => {
                    if (stdout) outputChannel.appendLine(stdout);
                    if (stderr) outputChannel.appendLine(stderr);
                    if (error) {
                        reject(error);
                    } else {
                        resolve({ stdout, stderr });
                    }
                }
            );
        });

        outputChannel.appendLine(`✓ Successfully pushed ${unpushedCount} commit(s) to origin/${branchName}`);
        vscode.window.showInformationMessage(`✓ Changes synced to GitLab (${unpushedCount} commit(s) pushed)`);
        return { pushed: true, commitsCount: unpushedCount, skipped: false };

    } catch (error) {
        outputChannel.appendLine(`❌ Auto-push failed: ${error.message}`);

        let errorMessage = error.message;
        if (errorMessage.includes('Authentication failed')) {
            errorMessage = 'Authentication failed. Check your Git credentials for GitLab.';
        } else if (errorMessage.includes('Permission denied')) {
            errorMessage = 'Permission denied. Verify you have push access to this repository.';
        } else if (errorMessage.includes('Could not resolve host')) {
            errorMessage = 'Network error. Check your internet connection.';
        }

        return { pushed: false, commitsCount: 0, skipped: false, error: errorMessage };
    }
}

// Helper: Check if remote branches actually differ before creating MR
// This prevents creating MRs when branches are identical (already merged, etc.)
async function checkRemoteBranchDifferences(repo, sourceBranch, targetBranch) {
    const cp = require('child_process');
    const workspaceRoot = repo.rootUri.fsPath;
    
    outputChannel.appendLine(`Checking differences between origin/${sourceBranch} and origin/${targetBranch}...`);
    
    try {
        // First, fetch latest from remote to ensure we have up-to-date refs
        outputChannel.appendLine('Fetching latest from remote...');
        await new Promise((resolve) => {
            cp.exec('git fetch origin', { cwd: workspaceRoot }, (error, stdout, stderr) => {
                if (error) {
                    outputChannel.appendLine(`Fetch warning: ${error.message}`);
                    // Don't reject - fetch might partially succeed or branch might not exist yet
                }
                if (stderr) outputChannel.appendLine(`Fetch output: ${stderr}`);
                resolve();
            });
        });
        
        // Check if source branch exists on remote
        const checkSourceBranch = await new Promise((resolve) => {
            cp.exec(`git rev-parse --verify origin/${sourceBranch}`, { cwd: workspaceRoot }, (error) => {
                if (error) {
                    resolve(false);
                } else {
                    resolve(true);
                }
            });
        });
        
        if (!checkSourceBranch) {
            outputChannel.appendLine(`Source branch origin/${sourceBranch} not found on remote`);
            return { 
                hasDifferences: false, 
                reason: `Branch '${sourceBranch}' is not available on GitLab. This shouldn't happen after publishing - try running the scan again.`,
                commitsAhead: 0 
            };
        }
        
        // Check if target branch exists on remote
        const checkTargetBranch = await new Promise((resolve) => {
            cp.exec(`git rev-parse --verify origin/${targetBranch}`, { cwd: workspaceRoot }, (error) => {
                if (error) {
                    resolve(false);
                } else {
                    resolve(true);
                }
            });
        });
        
        if (!checkTargetBranch) {
            outputChannel.appendLine(`Target branch origin/${targetBranch} not found on remote`);
            return { 
                hasDifferences: false, 
                reason: `Target branch '${targetBranch}' not found on GitLab.`,
                commitsAhead: 0 
            };
        }
        
        // Count commits that are in source but not in target (commits ahead)
        const revListCommand = `git rev-list --count origin/${targetBranch}..origin/${sourceBranch}`;
        outputChannel.appendLine(`Running: ${revListCommand}`);
        
        const commitsAhead = await new Promise((resolve, reject) => {
            cp.exec(revListCommand, { cwd: workspaceRoot }, (error, stdout) => {
                if (error) {
                    outputChannel.appendLine(`Error counting commits: ${error.message}`);
                    reject(error);
                } else {
                    const count = parseInt(stdout.trim(), 10);
                    outputChannel.appendLine(`Commits ahead: ${count}`);
                    resolve(count);
                }
            });
        });
        
        if (commitsAhead === 0) {
            outputChannel.appendLine(`No commits ahead - branches are identical on remote`);
            return { 
                hasDifferences: false, 
                reason: 'branches_identical',
                commitsAhead: 0 
            };
        }
        
        outputChannel.appendLine(`✓ Found ${commitsAhead} commit(s) ahead of ${targetBranch}`);
        return { 
            hasDifferences: true, 
            reason: 'ok',
            commitsAhead: commitsAhead 
        };
        
    } catch (error) {
        outputChannel.appendLine(`Error checking branch differences: ${error.message}`);
        // If we can't determine, allow MR creation (fail open to not break workflow)
        outputChannel.appendLine('⚠️  Cannot verify branch differences, proceeding with MR creation...');
        return { 
            hasDifferences: true, 
            reason: 'unable_to_verify',
            commitsAhead: -1 
        };
    }
}

// FIX #2: Parse git diff output to extract only changed lines
function parseDiffOutput(diffOutput) {
    const lines = diffOutput.split('\n');
    const changedLines = [];
    let currentLine = 0;
    let inHunk = false;
    
    for (const line of lines) {
        // Match hunk headers like: @@ -10,5 +10,7 @@
        const hunkMatch = line.match(/^@@ -\d+,?\d* \+(\d+),?\d* @@/);
        if (hunkMatch) {
            currentLine = parseInt(hunkMatch[1]);
            inHunk = true;
            continue;
        }
        
        if (inHunk) {
            if (line.startsWith('+') && !line.startsWith('+++')) {
                // This is an added line
                changedLines.push({
                    lineNumber: currentLine,
                    content: line.substring(1), // Remove the '+' prefix
                    type: 'added'
                });
                currentLine++;
            } else if (line.startsWith('-') && !line.startsWith('---')) {
                // This is a deleted line (don't increment line number)
                changedLines.push({
                    lineNumber: currentLine,
                    content: line.substring(1), // Remove the '-' prefix
                    type: 'deleted'
                });
            } else if (line.startsWith(' ')) {
                // Context line (unchanged)
                currentLine++;
            }
        }
    }
    
    return changedLines;
}

// DEPRECATED: Old function replaced by getChangedFilesWithDiff
// Removed to avoid unused function warning

// UPDATED: Check if file is a source code file worth scanning
function isSourceCodeFile(filePath) {
    const extensions = ['.js', '.ts', '.jsx', '.tsx', '.py', '.java', '.go', '.rb', '.php', '.cs', '.cpp', '.c', '.sql', '.sh'];
    return extensions.some(ext => filePath.endsWith(ext));
}

// Helper: Select the Copilot model that matches what the user has active in Copilot Chat.
// Priority order:
//   1. GitHub Copilot Chat extension API  (detects the selected model automatically)
//   2. VS Code configuration keys known to store Copilot Chat's model choice
//   3. Session cache   (model picked earlier in this VS Code window)
//   4. Global state    (model picked in a previous VS Code session)
//   5. QuickPick       (ask once when auto-detection fails; cache the answer)
async function selectWorkingCopilotModel(context = null) {
    outputChannel.appendLine('\nSelecting Copilot model (auto-detecting from Copilot Chat)...');

    const allModels = await vscode.lm.selectChatModels({ vendor: 'copilot' });
    if (allModels.length === 0) {
        outputChannel.appendLine('ERROR: No Copilot models available!');
        return null;
    }
    outputChannel.appendLine(`Available Copilot models: ${allModels.map(m => m.family).join(', ')}`);

    // Helper: resolve a family string against available models
    const resolveFamily = (family) => family
        ? allModels.find(m => m.family === family || m.id === family
            || m.family?.toLowerCase() === family?.toLowerCase())
        : null;

    // ─── STEP 1: GitHub Copilot Chat extension API ───────────────────────────
    let detectedFamily = null;
    try {
        const copilotChatExt = vscode.extensions.getExtension('github.copilot-chat');
        if (copilotChatExt?.isActive) {
            const api = copilotChatExt.exports;
            // Try every known API shape across Copilot Chat versions
            const rawModel =
                api?.getSelectedChatModel?.()        // hypothetical public API
                ?? api?.getActiveChatModel?.()
                ?? api?.chatModel                    // direct property
                ?? api?.languageModel
                ?? api?.defaultModel;

            if (rawModel) {
                const candidate = rawModel.family ?? rawModel.modelId ?? rawModel.id ?? rawModel;
                if (typeof candidate === 'string') {
                    const matched = resolveFamily(candidate);
                    if (matched) {
                        detectedFamily = matched.family;
                        outputChannel.appendLine(`Step 1 ✓ Detected via Copilot Chat API: ${detectedFamily}`);
                    }
                }
            }
        }
    } catch (e) {
        outputChannel.appendLine(`Step 1: Copilot Chat API not accessible — ${e.message}`);
    }

    // ─── STEP 2: VS Code configuration (Copilot Chat may store selection here) ─
    if (!detectedFamily) {
        try {
            const copilotCfg = vscode.workspace.getConfiguration('github.copilot.chat');
            // Known/observed config keys where Copilot Chat stores its model choice
            const keysToTry = [
                'experimental.languageModelId',
                'languageModelId',
                'defaultChatModel',
                'modelId',
                'preferredModel'
            ];
            for (const key of keysToTry) {
                const val = copilotCfg.get(key);
                if (val && typeof val === 'string') {
                    const matched = allModels.find(
                        m => m.id === val || m.family === val
                          || val.toLowerCase().includes(m.family?.toLowerCase())
                    );
                    if (matched) {
                        detectedFamily = matched.family;
                        outputChannel.appendLine(`Step 2 ✓ Detected via Copilot config (${key}): ${detectedFamily}`);
                        break;
                    }
                }
            }
        } catch (e) {
            outputChannel.appendLine(`Step 2: Copilot config not readable — ${e.message}`);
        }
    }

    // ─── STEP 3: Session-level cache (set earlier in this window) ────────────
    if (!detectedFamily && selectedCopilotModelFamily) {
        const cached = resolveFamily(selectedCopilotModelFamily);
        if (cached) {
            detectedFamily = cached.family;
            outputChannel.appendLine(`Step 3 ✓ Using session-cached model: ${detectedFamily}`);
        } else {
            outputChannel.appendLine(`Step 3: Cached model '${selectedCopilotModelFamily}' no longer available`);
            selectedCopilotModelFamily = null;
        }
    }

    // ─── STEP 4: Global state persistence (across VS Code restarts) ──────────
    if (!detectedFamily && context) {
        const persisted = context.globalState.get('preferredCopilotModelFamily');
        if (persisted) {
            const match = resolveFamily(persisted);
            if (match) {
                detectedFamily = match.family;
                outputChannel.appendLine(`Step 4 ✓ Using persisted model preference: ${detectedFamily}`);
            } else {
                outputChannel.appendLine(`Step 4: Persisted model '${persisted}' no longer available`);
                await context.globalState.update('preferredCopilotModelFamily', undefined);
            }
        }
    }

    // If we found a model via steps 1-4, use it
    if (detectedFamily) {
        const model = resolveFamily(detectedFamily);
        if (model) {
            selectedCopilotModelFamily = model.family; // Keep session cache fresh
            outputChannel.appendLine(`✓ Using model: ${model.family} (${model.vendor})`);
            return { model, family: model.family };
        }
    }

    // ─── STEP 5: Only one model available — use it without asking ────────────
    if (allModels.length === 1) {
        selectedCopilotModelFamily = allModels[0].family;
        outputChannel.appendLine(`✓ Only one model available, using: ${allModels[0].family}`);
        return { model: allModels[0], family: allModels[0].family };
    }

    // ─── STEP 6: QuickPick — ask the user once, then cache ───────────────────
    outputChannel.appendLine('Auto-detection failed, prompting user to select model...');
    const items = allModels.map(m => ({
        label: m.family,
        description: m.id || m.version || '',
        detail: 'Choose the same model you have selected in the Copilot Chat panel',
        model: m
    }));

    const picked = await vscode.window.showQuickPick(items, {
        placeHolder: 'Select the Copilot model that matches your Copilot Chat panel selection',
        title: 'Choose Copilot Model for Security Scanning',
        ignoreFocusOut: true
    });

    const chosen = picked ? picked.model : allModels[0];
    selectedCopilotModelFamily = chosen.family;

    // Persist so we don't ask again next session
    if (context) {
        await context.globalState.update('preferredCopilotModelFamily', chosen.family);
    }

    outputChannel.appendLine(`✓ User selected: ${chosen.family} (cached for future scans)`);
    vscode.window.showInformationMessage(
        `Copilot scan model set to: ${chosen.family}. Run "GitLab Security: Change Scan Model" to change it.`
    );
    return { model: chosen, family: chosen.family };
}

// Helper: Send request to Copilot with retry logic and error handling
async function sendCopilotRequest(model, messages, context = 'request', maxRetries = 2) {
    let lastError = null;
    
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
        try {
            if (attempt > 0) {
                outputChannel.appendLine(`Retry attempt ${attempt}/${maxRetries} for ${context}...`);
                // Wait briefly before retry
                await new Promise(resolve => setTimeout(resolve, 1000 * attempt));
            }
            
            const cancellationToken = new vscode.CancellationTokenSource().token;
            const response = await model.sendRequest(messages, {}, cancellationToken);
            
            let responseText = '';
            for await (const chunk of response.text) {
                responseText += chunk;
            }
            
            // Validate response is not empty
            if (!responseText || responseText.trim().length === 0) {
                throw new Error('Received empty response from model');
            }
            
            return responseText;
            
        } catch (error) {
            lastError = error;
            const errorMsg = error.message || String(error);
            
            outputChannel.appendLine(`ERROR on attempt ${attempt + 1}: ${errorMsg}`);
            
            // Check for specific error types
            if (errorMsg.includes('no choices') || errorMsg.includes('No choices')) {
                outputChannel.appendLine('⚠️ Model returned no choices - may be unavailable or overloaded');
            } else if (errorMsg.includes('rate limit')) {
                outputChannel.appendLine('⚠️ Rate limit hit - waiting before retry');
                await new Promise(resolve => setTimeout(resolve, 3000));
            } else if (errorMsg.includes('cancelled') || errorMsg.includes('canceled')) {
                outputChannel.appendLine('⚠️ Request was cancelled');
                throw error; // Don't retry cancellations
            }
            
            // If last attempt, throw the error
            if (attempt === maxRetries) {
                throw lastError;
            }
        }
    }
    
    throw lastError || new Error('Failed to get response from Copilot');
}

// Helper: Validate GitLab token by testing it with a simple API call
async function validateGitLabToken(token, baseUrl) {
    outputChannel.appendLine('\n🔐 Validating GitLab token...');
    outputChannel.appendLine(`Testing token against: ${baseUrl}`);
    
    // Validate token format
    if (!token || typeof token !== 'string') {
        outputChannel.appendLine('ERROR: Token is not a valid string');
        return { valid: false, error: 'Token is not a valid string' };
    }
    
    // Check token format (GitLab tokens typically start with specific prefixes)
    const tokenPrefix = token.substring(0, Math.min(10, token.length));
    outputChannel.appendLine(`Token format: starts with "${tokenPrefix.substring(0, 4)}..." (${token.length} chars)`);
    
    // GitLab personal access tokens usually start with "glpat-" or are 20+ characters
    if (token.length < 10) {
        outputChannel.appendLine('WARNING: Token seems too short (< 10 chars)');
        return { valid: false, error: 'Token appears to be too short. GitLab tokens are typically 20+ characters.' };
    }
    
    try {
        // Test token with a simple API call (get current user info)
        const client = axios.create({
            baseURL: `${baseUrl}/api/v4`,
            headers: { 'PRIVATE-TOKEN': token },
            timeout: 10000
        });
        
        outputChannel.appendLine('Making test API call to /user...');
        const response = await client.get('/user');
        
        if (response.status === 200 && response.data) {
            const username = response.data.username || response.data.name || 'unknown';
            const userId = response.data.id || 'unknown';
            outputChannel.appendLine(`✓ Token is valid!`);
            outputChannel.appendLine(`  Authenticated as: ${username} (ID: ${userId})`);
            
            // Check token scopes if available
            const scopes = response.headers['x-gitlab-token-scopes'];
            if (scopes) {
                outputChannel.appendLine(`  Token scopes: ${scopes}`);
                if (!scopes.includes('api')) {
                    outputChannel.appendLine('  WARNING: Token may lack "api" scope needed for MR operations');
                    return { 
                        valid: true, 
                        warning: 'Token lacks "api" scope. You may not be able to create/update merge requests.',
                        user: username
                    };
                }
            }
            
            return { valid: true, user: username, userId: userId };
        }
        
        outputChannel.appendLine('WARNING: Unexpected response from token validation');
        return { valid: false, error: 'Unexpected response format from GitLab API' };
        
    } catch (error) {
        outputChannel.appendLine(`ERROR validating token: ${error.message}`);
        
        if (error.response) {
            const status = error.response.status;
            outputChannel.appendLine(`Response status: ${status}`);
            
            if (status === 401) {
                outputChannel.appendLine('Token is INVALID or EXPIRED');
                return { 
                    valid: false, 
                    error: 'Token is invalid or expired. Please generate a new token from GitLab.',
                    status: 401
                };
            } else if (status === 403) {
                outputChannel.appendLine('Token lacks required permissions');
                return { 
                    valid: false, 
                    error: 'Token lacks required permissions. Ensure it has "api" scope.',
                    status: 403
                };
            } else {
                return { 
                    valid: false, 
                    error: `GitLab API error: ${status} ${error.response.statusText}`,
                    status: status
                };
            }
        } else if (error.code === 'ENOTFOUND' || error.code === 'ETIMEDOUT') {
            return { 
                valid: false, 
                error: `Cannot reach ${baseUrl}. Check your network connection or baseUrl setting.`,
                code: error.code
            };
        } else {
            return { 
                valid: false, 
                error: `Network error: ${error.message}`,
                code: error.code
            };
        }
    }
}

// UPDATED: Scan files for security vulnerabilities using GitHub Copilot's codebase knowledge
// FIX #2 & #3: Now analyzes only changed lines and uses explicit codebase knowledge prompts
async function scanForVulnerabilities(files, severityLevels, context = null) {
    const vulnerabilities = [];

    try {
        outputChannel.appendLine('\nInitializing Copilot model...');
        
        // Access GitHub Copilot through VS Code's Language Model API
        // Detects the model the user has selected in their Copilot Chat panel
        const modelResult = await selectWorkingCopilotModel(context);
        
        if (!modelResult) {
            outputChannel.appendLine('ERROR: No Copilot models available!');
            vscode.window.showErrorMessage('GitHub Copilot not available. Please ensure Copilot is enabled.');
            return vulnerabilities;
        }

        const model = modelResult.model;
        outputChannel.appendLine(`✓ Using model: ${model.family} (${model.vendor})`);
        console.log(`Using model: ${model.family} (${model.vendor})`);
        vscode.window.showInformationMessage(`Using Copilot model: ${model.family} for security analysis`);

        // UPDATED: Scan each file for vulnerabilities
        for (const file of files) {
            outputChannel.appendLine(`\n--- Scanning: ${file.path} ---`);
            
            let prompt;
            // Track which line numbers are actually changed — used to filter hallucinated results
            let changedLineNumbers = new Set();

            if (file.diff && file.diff.length > 0) {
                // Only analyse lines that were actually added/modified in this commit
                const addedLines = file.diff.filter(d => d.type === 'added');
                addedLines.forEach(d => changedLineNumbers.add(d.lineNumber));

                const changedCode = addedLines
                    .map(d => `Line ${d.lineNumber}: ${d.content}`)
                    .join('\n');

                outputChannel.appendLine(`Analyzing ${addedLines.length} added/modified lines`);
                outputChannel.appendLine(`Changed line numbers: ${[...changedLineNumbers].join(', ')}`);

                // ANTI-HALLUCINATION: Only send the changed lines — no full file context.
                // Sending the full file causes the model to report vulnerabilities on
                // unchanged lines, producing phantom findings on successive commits.
                prompt = `You are a strict security auditor. Your role is to find CONFIRMED, CERTAIN security vulnerabilities — NOT theoretical or speculative ones. Only report an issue if you are highly confident it is real and exploitable.

File: ${file.path}

**CHANGED LINES IN THIS COMMIT (these are the ONLY lines you may analyse):**
\`\`\`
${changedCode}
\`\`\`

**STRICT RULES — read carefully before responding:**
1. Report ONLY vulnerabilities whose line number appears in the list above.
2. Do NOT report vulnerabilities on lines that are NOT listed above.
3. Do NOT invent vulnerabilities. If you are less than 80% confident, do NOT report it.
4. Do NOT repeat issues already present in the unchanged parts of the file.
5. Focus only on the actual code shown — not on hypothetical surrounding code.

**Vulnerability categories to check (only on the changed lines):**
- Injection: SQL, command, LDAP, XSS, XXE
- Auth/Authz: missing access control, hardcoded credentials
- Data exposure: secrets in code, sensitive data in logs
- Cryptography: weak algorithms (MD5/SHA1), insecure random
- Input validation: missing checks on the changed input paths
- Dangerous API usage: eval, exec, deserialization on changed lines

Respond in this EXACT JSON format with NO additional text:
{
  "vulnerabilities": [
    {
      "severity": "critical|high|medium|low",
      "type": "concise vulnerability type name",
      "description": "specific explanation referencing the actual changed code",
      "line": <exact line number from the list above>,
      "recommendation": "concrete fix for this specific line",
      "cwe": "CWE-XXX if applicable"
    }
  ]
}

Return {"vulnerabilities": []} if no confirmed vulnerabilities exist on the changed lines.`;

            } else {
                // Full file analysis for uncommitted changes (no diff available)
                // Still apply strict confidence rules to reduce hallucinations
                const fileLines = (file.content || '').split('\n');
                fileLines.forEach((_, idx) => changedLineNumbers.add(idx + 1)); // all lines are "changed"

                outputChannel.appendLine('Analyzing full file content (uncommitted changes)');

                prompt = `You are a strict security auditor. Your role is to find CONFIRMED, CERTAIN security vulnerabilities — NOT theoretical or speculative ones. Only report an issue if you are highly confident it is real and exploitable.

File: ${file.path}

\`\`\`
${file.content}
\`\`\`

**STRICT RULES:**
1. Only report vulnerabilities you are at least 80% confident are real and exploitable.
2. Do NOT hallucinate issues. If the evidence in the code is ambiguous, skip it.
3. Prioritise concrete, verifiable problems over stylistic or hypothetical concerns.

**Vulnerability categories to check:**
- Injection: SQL, command, LDAP, XSS, XXE
- Auth/Authz: missing access control, hardcoded credentials
- Data exposure: secrets in code, sensitive data in logs
- Cryptography: weak algorithms (MD5/SHA1), insecure random
- Input validation: missing or bypassable checks
- Dangerous API usage: eval, exec, deserialization

Respond in this EXACT JSON format with NO additional text:
{
  "vulnerabilities": [
    {
      "severity": "critical|high|medium|low",
      "type": "concise vulnerability type name",
      "description": "specific explanation referencing the actual code",
      "line": <line number>,
      "recommendation": "concrete fix for this specific line",
      "cwe": "CWE-XXX if applicable"
    }
  ]
}

Return {"vulnerabilities": []} if no confirmed vulnerabilities exist.`;
            }

            try {
                outputChannel.appendLine('Sending to Copilot...');
                const messages = [vscode.LanguageModelChatMessage.User(prompt)];
                
                // Use helper function with retry logic
                const responseText = await sendCopilotRequest(
                    model, 
                    messages, 
                    `scanning ${file.path}`,
                    2 // max retries
                );

                outputChannel.appendLine(`Copilot response (${responseText.length} chars):`);
                outputChannel.appendLine(responseText.substring(0, 500) + (responseText.length > 500 ? '...' : ''));

                // Parse response
                const jsonMatch = responseText.match(/\{[\s\S]*\}/);
                if (jsonMatch) {
                    const result = JSON.parse(jsonMatch[0]);
                    if (result.vulnerabilities && Array.isArray(result.vulnerabilities)) {
                        outputChannel.appendLine(`Raw findings from model: ${result.vulnerabilities.length}`);

                        for (const vuln of result.vulnerabilities) {
                            if (!severityLevels.includes(vuln.severity)) continue;

                            // ANTI-HALLUCINATION filter: for diff-based scans, reject any finding
                            // whose reported line number does not fall on or very near a changed line.
                            // A tolerance of ±3 lines accounts for minor off-by-one variations in
                            // how the model counts lines from context.
                            if (changedLineNumbers.size > 0 && file.diff && file.diff.length > 0) {
                                const reportedLine = Number(vuln.line) || 0;
                                const isOnChangedLine = [...changedLineNumbers].some(
                                    cl => Math.abs(cl - reportedLine) <= 3
                                );
                                if (!isOnChangedLine) {
                                    outputChannel.appendLine(
                                        `  ⚠ FILTERED (hallucination guard): line ${reportedLine} not in changed lines — "${vuln.type}"`
                                    );
                                    continue;
                                }
                            }

                            vulnerabilities.push({ ...vuln, file: file.path });
                            outputChannel.appendLine(`  ✓ Added: ${vuln.severity} - ${vuln.type} @ line ${vuln.line}`);
                        }

                        outputChannel.appendLine(`Accepted after filtering: ${vulnerabilities.filter(v => v.file === file.path).length}`);
                    }
                } else {
                    outputChannel.appendLine('WARNING: Could not parse JSON from Copilot response');
                }
            } catch (error) {
                const errorMsg = error.message || String(error);
                outputChannel.appendLine(`ERROR scanning ${file.path}: ${errorMsg}`);
                console.error(`Error scanning ${file.path}:`, error);
                
                // Show user-friendly error for specific cases
                if (errorMsg.includes('no choices') || errorMsg.includes('No choices')) {
                    vscode.window.showWarningMessage(`Copilot model unavailable for ${file.path}. Please ensure GitHub Copilot is enabled and try again.`);
                } else if (errorMsg.includes('rate limit')) {
                    vscode.window.showWarningMessage(`Rate limit reached. Please wait a moment and try again.`);
                }
            }
        }
    } catch (error) {
        outputChannel.appendLine(`ERROR: ${error.message}`);
        console.error('Error accessing Copilot:', error);
        vscode.window.showErrorMessage('Failed to access GitHub Copilot for security scanning.');
    }

    return vulnerabilities;
}

// SECURITY_SEPARATOR: Used to distinguish user description from security findings
const SECURITY_SEPARATOR = '\n\n---\nSecurity Scan Results\n\n';

// Helper: Extract user description from existing MR (everything before security section)
function extractUserDescription(fullDescription) {
    if (!fullDescription) return '';
    
    // Split on the security separator
    const parts = fullDescription.split('## 🔒 Security Scan Results');
    if (parts.length > 1) {
        // Return everything before the security section, trimmed
        return parts[0].replace(/\n*---\n*$/, '').trim();
    }
    
    // If no separator found, check if this looks like a security-only description
    if (fullDescription.includes('Security Scan Results') || fullDescription.includes('Scanner:')) {
        return ''; // This is likely an old security-only description
    }
    
    // Otherwise, treat entire description as user content
    return fullDescription.trim();
}

// Helper: Combine user description with security findings
function combineDescriptions(userDescription, securityFindings) {
    const trimmedUserDesc = (userDescription || '').trim();
    
    if (trimmedUserDesc.length === 0) {
        // No user description, just security findings with separator
        return SECURITY_SEPARATOR.trim() + '\n\n' + securityFindings;
    }
    
    // Combine: user description + separator + security findings
    return trimmedUserDesc + SECURITY_SEPARATOR + securityFindings;
}

// FIX #2: Generate simplified MR description (no CWE links, no recommendations)
function generateMRDescription(allVulns, criticalVulns, highVulns, mediumVulns) {
    const scanDate = new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
    const scanTime = new Date().toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', timeZoneName: 'short' });

    // Opening summary sentence
    const totalCount = allVulns.length;
    const parts = [];
    if (criticalVulns.length > 0) parts.push(`${criticalVulns.length} critical`);
    if (highVulns.length > 0) parts.push(`${highVulns.length} high`);
    if (mediumVulns.length > 0) parts.push(`${mediumVulns.length} medium`);
    const severitySummary = parts.length > 0 ? parts.join(', ') : 'no';

    let description = `A security scan was run on ${scanDate} at ${scanTime} using GitHub Copilot. `;
    description += `The scan found ${totalCount} issue${totalCount !== 1 ? 's' : ''} (${severitySummary} severity).\n\n`;

    // Critical issues
    if (criticalVulns.length > 0) {
        description += `Critical Severity Issues\n\n`;
        criticalVulns.forEach((vuln, idx) => {
            description += `${idx + 1}. ${vuln.type}\n`;
            description += `   File: ${vuln.file}${vuln.line ? `, line ${vuln.line}` : ''}\n`;
            description += `   ${vuln.description}\n\n`;
        });
    }

    // High issues
    if (highVulns.length > 0) {
        description += `High Severity Issues\n\n`;
        highVulns.forEach((vuln, idx) => {
            description += `${idx + 1}. ${vuln.type}\n`;
            description += `   File: ${vuln.file}${vuln.line ? `, line ${vuln.line}` : ''}\n`;
            description += `   ${vuln.description}\n\n`;
        });
    }

    // Medium issues
    if (mediumVulns.length > 0) {
        description += `Medium Severity Issues\n\n`;
        mediumVulns.forEach((vuln, idx) => {
            description += `${idx + 1}. ${vuln.type}\n`;
            description += `   File: ${vuln.file}${vuln.line ? `, line ${vuln.line}` : ''}\n`;
            description += `   ${vuln.description}\n\n`;
        });
    }

    description += `Generated by GitLab Security MR Scanner using GitHub Copilot.\n`;

    return description.trim();
}

// UPDATED: Show vulnerability details in output channel
function showVulnerabilityDetails(vulnerabilities) {
    const outputChannel = vscode.window.createOutputChannel('Security Scan Results');
    outputChannel.clear();
    outputChannel.appendLine('🔒 SECURITY SCAN RESULTS');
    outputChannel.appendLine('='.repeat(80));
    outputChannel.appendLine('');

    const grouped = {
        critical: vulnerabilities.filter(v => v.severity === 'critical'),
        high: vulnerabilities.filter(v => v.severity === 'high'),
        medium: vulnerabilities.filter(v => v.severity === 'medium')
    };

    for (const [severity, vulns] of Object.entries(grouped)) {
        if (vulns.length > 0) {
            outputChannel.appendLine(`${severity.toUpperCase()} SEVERITY (${vulns.length}):`);
            outputChannel.appendLine('-'.repeat(80));
            
            vulns.forEach((vuln, idx) => {
                outputChannel.appendLine(`${idx + 1}. ${vuln.type} in ${vuln.file}${vuln.line ? ':' + vuln.line : ''}`);
                outputChannel.appendLine(`   Description: ${vuln.description}`);
                outputChannel.appendLine(`   Recommendation: ${vuln.recommendation}`);
                outputChannel.appendLine('');
            });
        }
    }

    outputChannel.show();
}

// FIX: Improved project path extraction with proper namespace handling
function extractProjectPath(remoteUrl, baseUrl) {
    try {
        outputChannel.appendLine(`\nExtracting project path from: ${remoteUrl}`);
        outputChannel.appendLine(`Base URL: ${baseUrl}`);
        
        // Extract only the domain from baseUrl (remove any path components)
        // Example: https://gitlab.otxlab.net/hariharasudm -> gitlab.otxlab.net
        const baseUrlMatch = baseUrl.match(/^https?:\/\/([^\/]+)/);
        const normalizedHost = baseUrlMatch ? baseUrlMatch[1] : baseUrl.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
        outputChannel.appendLine(`Normalized host (domain only): ${normalizedHost}`);
        
        // Remove .git extension if present
        let cleaned = remoteUrl.replace(/\.git$/, '');
        outputChannel.appendLine(`Cleaned URL: ${cleaned}`);
        
        // Handle SSH format: git@gitlab.com:namespace/project
        const sshPattern = `^git@${normalizedHost.replace(/\./g, '\\.')}:(.+)$`;
        const sshRegex = new RegExp(sshPattern);
        
        if (sshRegex.test(cleaned)) {
            const path = cleaned.replace(sshRegex, '$1');
            outputChannel.appendLine(`Matched SSH format, path: ${path}`);
            return path;
        }
        
        // Handle HTTPS format: https://gitlab.com/namespace/project
        // This will extract everything after the domain
        const httpsPattern = `^https?:\\/\\/${normalizedHost.replace(/\./g, '\\.')}\\/(.+)$`;
        const httpsRegex = new RegExp(httpsPattern);
        
        if (httpsRegex.test(cleaned)) {
            const path = cleaned.replace(httpsRegex, '$1');
            outputChannel.appendLine(`Matched HTTPS format, path: ${path}`);
            return path;
        }
        
        // If no match, try to extract anything after the domain
        const domainPattern = `^https?:\\/\\/[^\\/]+\\/(.+)$`;
        const domainMatch = cleaned.match(new RegExp(domainPattern));
        if (domainMatch) {
            const path = domainMatch[1];
            outputChannel.appendLine(`Domain-based extraction, path: ${path}`);
            return path;
        }
        
        // Try SSH format without explicit domain match
        const sshFallback = cleaned.match(/^git@[^:]+:(.+)$/);
        if (sshFallback) {
            const path = sshFallback[1];
            outputChannel.appendLine(`SSH fallback extraction, path: ${path}`);
            return path;
        }
        
        outputChannel.appendLine('ERROR: Could not extract project path');
        return null;
        
    } catch (error) {
        outputChannel.appendLine(`ERROR in extractProjectPath: ${error.message}`);
        return null;
    }
}

// NEW: Fix vulnerabilities using Copilot
// FIX: Persistent vulnerability list - filters out already fixed items
async function fixIssuesUsingCopilot(context) {
    try {
        if (!lastScanVulnerabilities || lastScanVulnerabilities.length === 0) {
            vscode.window.showWarningMessage('No vulnerabilities from recent scan. Please run a security scan first.');
            const runScan = await vscode.window.showInformationMessage('Run security scan now?', 'Run Scan', 'Cancel');
            if (runScan === 'Run Scan') {
                await scanAndCreateMR(context, false);
            }
            return;
        }
        
        // Filter out already fixed vulnerabilities
        const remainingVulnerabilities = lastScanVulnerabilities.filter(v => !fixedVulnerabilityIds.has(v._id));
        
        if (remainingVulnerabilities.length === 0) {
            const totalFixed = fixedVulnerabilityIds.size;
            vscode.window.showInformationMessage(`✓ All vulnerabilities from the last scan have been fixed! (${totalFixed} total)`);
            const rescan = await vscode.window.showInformationMessage(
                'Run a new security scan to check for any remaining issues?',
                'Run New Scan',
                'Done'
            );
            if (rescan === 'Run New Scan') {
                await scanAndCreateMR(context, false);
            }
            return;
        }
        
        // Show count of remaining vs fixed
        const fixedCount = fixedVulnerabilityIds.size;
        const totalCount = lastScanVulnerabilities.length;
        outputChannel.appendLine(`\n📋 Vulnerability Status: ${fixedCount} fixed, ${remainingVulnerabilities.length} remaining (${totalCount} total)`);

        outputChannel.appendLine('\n' + '='.repeat(80));
        outputChannel.appendLine('Starting vulnerability fix with Copilot...');
        outputChannel.show(true);

        // Create quick pick items from REMAINING vulnerabilities only (allow multi-select)
        const quickPickItems = remainingVulnerabilities.map((vuln, idx) => {
            return {
                label: `${idx + 1}. ${vuln.severity.toUpperCase()} - ${vuln.type}`,
                description: `in ${vuln.file}:${vuln.line || '?'}`,
                detail: vuln.description,
                vulnerability: vuln,
                picked: false // Don't pre-select
            };
        });

        // Show quick pick with count and status
        const pickTitle = fixedCount > 0 
            ? `Fix Vulnerabilities (${fixedCount}/${totalCount} already fixed)` 
            : 'Fix Vulnerabilities with Copilot';
        
        const selectedItems = await vscode.window.showQuickPick(quickPickItems, {
            placeHolder: `Select vulnerabilities to fix (${remainingVulnerabilities.length} remaining)`,
            matchOnDescription: true,
            matchOnDetail: true,
            canPickMany: true,
            ignoreFocusOut: true,
            title: pickTitle
        });

        if (!selectedItems || selectedItems.length === 0) {
            outputChannel.appendLine('User cancelled vulnerability selection');
            const remaining = remainingVulnerabilities.length;
            if (remaining > 0) {
                vscode.window.showInformationMessage(`${remaining} vulnerabilitie(s) still need fixing. Run this command again when ready.`);
            }
            return;
        }

        let successfullyFixed = 0;
        let failedToFix = 0;

        // Process each selected vulnerability sequentially
        for (let i = 0; i < selectedItems.length; i++) {
            const sel = selectedItems[i];
            const vuln = sel.vulnerability;
            
            outputChannel.appendLine(`\n${'='.repeat(80)}`);
            outputChannel.appendLine(`Processing ${i + 1}/${selectedItems.length}: ${vuln.type}`);
            outputChannel.appendLine(`${'='.repeat(80)}`);
            outputChannel.appendLine(`Vulnerability ID: ${vuln._id}`);
            outputChannel.appendLine(`File: ${vuln.file}:${vuln.line}`);
            outputChannel.appendLine(`Severity: ${vuln.severity}`);

            vscode.window.showInformationMessage(`🔧 [${i + 1}/${selectedItems.length}] Fixing: ${vuln.type}`);

            // Resolve file URI each iteration (file may change)
            const gitExtension = vscode.extensions.getExtension('vscode.git');
            if (!gitExtension) {
                vscode.window.showErrorMessage('Git extension not found.');
                return;
            }
            const git = gitExtension.exports.getAPI(1);
            const repo = git.repositories[0];
            if (!repo) {
                vscode.window.showErrorMessage('No Git repository found.');
                return;
            }

            const workspaceRoot = repo.rootUri.fsPath;
            const normalizedPath = vuln.file.replace(/\//g, '\\');
            const fullPath = `${workspaceRoot}\\${normalizedPath}`;
            const fileUri = vscode.Uri.file(fullPath);

            // FIX #1: Open file and capture the editor reference to avoid focus issues
            let originalDoc;
            let editor;
            try {
                originalDoc = await vscode.workspace.openTextDocument(fileUri);
            } catch (err) {
                outputChannel.appendLine(`ERROR: Could not open file ${vuln.file}: ${err.message}`);
                vscode.window.showErrorMessage(`Could not open file: ${vuln.file}`);
                failedToFix++;
                continue;
            }
            // Capture the editor reference when opening the document
            editor = await vscode.window.showTextDocument(originalDoc, { preview: false, preserveFocus: false });

            const lineNumber = (vuln.line || 1) - 1;
            const fileExtension = vuln.file.split('.').pop();

            // Build a concise fix prompt — no code blocks embedded.
            // The user's file is already open in the editor; Copilot Chat can see it via
            // workspace context. Sending large code blocks inflates token usage and
            // causes the model to reproduce boilerplate rather than addressing the issue.
            const fixPrompt = `Fix the following security vulnerability in \`${vuln.file}\`.

## Vulnerability
- **Type:** ${vuln.type}
- **Severity:** ${vuln.severity.toUpperCase()}
- **Line:** ${vuln.line || '?'}
- **Language:** ${fileExtension}
- **Description:** ${vuln.description}
- **Recommended Fix:** ${vuln.recommendation}
${vuln.cwe ? `- **CWE:** ${vuln.cwe}` : ''}

## Instructions
1. Open \`${vuln.file}\` and locate line ${vuln.line || '?'}.
2. Apply the minimal change needed to fix this specific vulnerability.
3. Do not refactor unrelated code.
4. If new imports are required, add them at the top of the file.
5. Briefly explain what you changed and why it fixes the issue.`;

            // Log the prompt for transparency
            outputChannel.appendLine('\n' + '='.repeat(80));
            outputChannel.appendLine('📝 FIX PROMPT (sending to Copilot Chat):');
            outputChannel.appendLine('='.repeat(80));
            outputChannel.appendLine(fixPrompt);
            outputChannel.appendLine('='.repeat(80));

            // Highlight the vulnerable region in the editor so user can see it
            const highlightRange = new vscode.Range(
                new vscode.Position(Math.max(0, lineNumber - 2), 0),
                new vscode.Position(Math.min(originalDoc.lineCount - 1, lineNumber + 2), 0)
            );
            editor.selection = new vscode.Selection(highlightRange.start, highlightRange.end);
            editor.revealRange(highlightRange, vscode.TextEditorRevealType.InCenter);

            // Open VS Code Copilot Chat with the prepared fix prompt
            try {
                await vscode.commands.executeCommand('workbench.action.chat.open', { query: fixPrompt });
                outputChannel.appendLine('✓ Copilot Chat opened with fix prompt');
            } catch (chatError) {
                outputChannel.appendLine(`ERROR opening Copilot Chat: ${chatError.message}`);
                vscode.window.showErrorMessage(
                    `Failed to open Copilot Chat: ${chatError.message}. Ensure the GitHub Copilot Chat extension is installed and enabled.`
                );
                failedToFix++;
                continue;
            }

            // Ask user to apply the fix from the chat panel, then confirm
            const remainingAfterThis = selectedItems.length - i - 1;
            let confirmMsg = `Fix request for "${vuln.type}" sent to Copilot Chat (${i + 1}/${selectedItems.length}). Apply the fix from the chat panel, then mark it as done.`;
            if (remainingAfterThis > 0) {
                confirmMsg += ` (${remainingAfterThis} more after this)`;
            }

            const userChoice = await vscode.window.showInformationMessage(
                confirmMsg,
                { modal: false },
                'Mark as Fixed',
                'Skip This',
                'Cancel All'
            );

            if (userChoice === 'Cancel All') {
                outputChannel.appendLine('User cancelled all remaining fixes');
                if (successfullyFixed > 0) {
                    vscode.window.showInformationMessage(`✓ Marked ${successfullyFixed} vulnerabilitie(s) as fixed before cancelling`);
                }
                break;
            }

            if (userChoice === 'Mark as Fixed') {
                outputChannel.appendLine(`✓ User marked "${vuln.type}" as fixed`);
                fixedVulnerabilityIds.add(vuln._id);
                successfullyFixed++;
                vscode.window.showInformationMessage(`✓ [${successfullyFixed}/${selectedItems.length}] Marked as fixed: ${vuln.type}`);
            } else {
                outputChannel.appendLine(`User skipped fix for: ${vuln.type}`);
                failedToFix++;
            }
        }
        
        // Show summary after processing all selected vulnerabilities
        outputChannel.appendLine('\n' + '='.repeat(80));
        outputChannel.appendLine('FIX SUMMARY');
        outputChannel.appendLine('='.repeat(80));
        outputChannel.appendLine(`✓ Marked as fixed: ${successfullyFixed}`);
        outputChannel.appendLine(`✗ Skipped: ${failedToFix}`);
        outputChannel.appendLine(`📋 Total fixed in session: ${fixedVulnerabilityIds.size}`);
        outputChannel.appendLine(`📋 Remaining vulnerabilities: ${lastScanVulnerabilities.length - fixedVulnerabilityIds.size}`);
        
        const remainingAfterFix = lastScanVulnerabilities.length - fixedVulnerabilityIds.size;
        
        if (successfullyFixed > 0) {
            vscode.window.showInformationMessage(
                `✓ Marked ${successfullyFixed} vulnerabilitie(s) as fixed via Copilot Chat! ${remainingAfterFix > 0 ? `${remainingAfterFix} remaining.` : 'All done!'}`,
                ...(remainingAfterFix > 0 ? ['Fix More', 'Done'] : ['Done'])
            ).then(choice => {
                if (choice === 'Fix More') {
                    // Recursively call to fix more from the remaining list
                    setTimeout(() => fixIssuesUsingCopilot(context), 500);
                }
            });
        } else if (failedToFix > 0) {
            vscode.window.showWarningMessage(`No vulnerabilities were marked as fixed. ${remainingAfterFix} still need attention.`);
        }
        
    } catch (error) {
        outputChannel.appendLine('\n' + '='.repeat(80));
        outputChannel.appendLine('ERROR in fixIssuesUsingCopilot:');
        outputChannel.appendLine(error.message);
        outputChannel.appendLine(error.stack || '');
        vscode.window.showErrorMessage(`Error fixing vulnerabilities: ${error.message}`);
    }
}

function deactivate() {
    if (autoScanDisposable) {
        autoScanDisposable.dispose();
    }
    if (outputChannel) {
        outputChannel.dispose();
    }
}

module.exports = {
    activate,
    deactivate
};
