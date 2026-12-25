const bridgeForm = document.querySelector('#connect-form');
const bridgeCode = document.querySelector('#bridge-code');
const entry = document.querySelector('#identity-entry');
const loginForm = document.querySelector('#login-form');
const identityCode = document.querySelector('#identity-code');
const created = document.querySelector('#created');
const generatedCode = document.querySelector('#generated-code');
const createdNote = document.querySelector('#created-note');
const active = document.querySelector('#identity-active');
const managementDialog = document.querySelector('#management-dialog');
const managementDialogTitle = document.querySelector('#management-dialog-title');
const addedCode = document.querySelector('#added-code');
const addedCodeView = document.querySelector('#added-code-view');
const managementPanes = {
  settings: document.querySelector('#management-settings-pane'),
  identity: document.querySelector('#management-identity-pane'),
  history: document.querySelector('#management-history-pane'),
};
const identityId = document.querySelector('#identity-id');
const inviteView = document.querySelector('#invite-view');
const inviteCode = document.querySelector('#invite-code');
const joinForm = document.querySelector('#join-form');
const joinCode = document.querySelector('#join-code');
const chatView = document.querySelector('#chat-view');
const chatStatus = document.querySelector('#chat-status');
const sendStatus = document.querySelector('#send-status');
const storageStatus = document.querySelector('#storage-status');
const historyList = document.querySelector('#history-list');
const managementHistoryStatus = document.querySelector('#management-history-status');
const historyDetail = document.querySelector('#history-detail');
const historyMessages = document.querySelector('#history-messages');
const historyFilter = document.querySelector('#history-filter');
const messageFilter = document.querySelector('#message-filter');
const verification = document.querySelector('#verification');
const sendForm = document.querySelector('#send-form');
const chatText = document.querySelector('#chat-text');
const conversation = document.querySelector('#conversation');
const message = document.querySelector('#message');
const returnToChat = document.querySelector('#return-to-chat');
const sessionKey = 'local-bridge-session';
const operationKey = 'local-chat-operation';
const restoreJobKey = 'local-history-restore-job';
const historyDeleteJobKey = 'local-history-delete-jobs';
const themeStorageKey = 'another-dimension-theme';
let token = sessionStorage.getItem(sessionKey);
let currentInvite = '';
let inviteFlowGeneration = 0;
let inviteCreationPending = false;
let roomCreationPending = false;
let operationId = null;
let canReturnToChat = false;
let latestChatSnapshot = null;
let messageCursor = 0;
// The DOM holds only the messages [messageWindowStart, messageCursor), because the cost
// of every layout grows with the number of rendered messages.
let messageWindowStart = 0;
let renderedMessages = [];
// Set while the reader is away in older messages, so that polling leaves the window alone.
let messagesDetached = false;
// Changes whenever the transcript is cleared, to discard pages fetched for the old one.
let transcriptGeneration = 0;
let transcriptRequest = null;
let announceTimer = null;
const messagePageSize = 256;
const maxRenderedMessages = 2 * messagePageSize;
let messageEpoch = null;
let lastRenderedMessageDate = null;
let lastRenderedMessageSender = '';
let pollTimer = null;
let pollGeneration = 0;
let lastPhase = '';
let sendingMessage = false;
let chatViewGeneration = 0;
let pendingConfirmationFocus = null;
const chatDrafts = new Map();
let selectedHistoryPeer = '';
let selectedHistoryMessages = [];
let selectedHistoryIndices = new Set();
let historyCursorStack = [null];
let historyNextCursor = null;
let historyPageVersion = null;
const historyDeletionPollers = new Set();
const historyPageSize = 50;
let verifiedPeers = new Set();
let reprotectSourceHandle = null;
let reprotectSourceName = '';
let reprotectOutput = null;
let reprotectPassword = '';
const reprotectWork = new window.ReprotectWork();
const backupImportWork = new window.ReprotectWork();
let identitySessionGeneration = 0;
let managementViewGeneration = 0;
let managementTaskGeneration = 0;
let pendingManagementHistoryNotices = [];
let historyOpenGeneration = 0;
let historyListGeneration = 0;
let historySummaries = [];
let dismissedTransitionKey = '';
let activeNetworkMode = 'general';
let addedCodeSaved = false;

function clearBackupImportState() {
  backupImportWork.begin();
  const result = document.querySelector('#history-backup-import-result');
  result.textContent = '';
  result.hidden = true;
  delete result.dataset.result;
  document.querySelector('#history-backup-file').value = '';
  document.querySelector('#history-backup-import-password').value = '';
}

function chatDraftKey(identity = identityId.textContent.trim(), operation = operationId, session = identitySessionGeneration) {
  return identity && operation ? `${session}:${identity}:${operation}` : '';
}

function clearChatDrafts() {
  chatDrafts.clear();
  chatText.value = '';
}

function applyTheme(theme, persist = true) {
  const selected = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.dataset.theme = selected;
  const toggle = document.querySelector('#theme-toggle');
  toggle.textContent = selected === 'dark' ? '라이트 모드' : '다크 모드';
  toggle.setAttribute('aria-pressed', String(selected === 'dark'));
  if (persist) {
    try { localStorage.setItem(themeStorageKey, selected); } catch (_) { /* keep the current page theme */ }
  }
}

let initialTheme = 'dark';
try {
  const savedTheme = localStorage.getItem(themeStorageKey);
  if (savedTheme === 'light' || savedTheme === 'dark') initialTheme = savedTheme;
} catch (_) { /* use the default theme when storage is unavailable */ }
applyTheme(initialTheme, false);
document.querySelector('#theme-toggle').addEventListener('click', () => {
  applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
});

const identityMenu = document.querySelector('#identity-menu');
const identityMenuToggle = document.querySelector('#identity-menu-toggle');

function clearAddedCodeDisplay() {
  addedCode.value = '';
  addedCodeView.hidden = true;
  addedCodeSaved = false;
}

function confirmAddedCodeDismissal() {
  const hasVisibleCode = !addedCodeView.hidden && Boolean(addedCode.value);
  if (hasVisibleCode && !addedCodeSaved && !window.confirm(
    '아직 파일로 저장하지 않은 코드가 표시되어 있습니다. 닫으면 코드가 지워져 다시 확인할 수 없습니다. 그래도 닫을까요?',
  )) return false;
  clearAddedCodeDisplay();
  return true;
}

function clearManagementHistoryStatus() {
  managementHistoryStatus.textContent = '';
  managementHistoryStatus.hidden = true;
}

function setManagementHistoryStatus(text) {
  if (!managementDialog.open || managementPanes.history.hidden) return;
  managementHistoryStatus.textContent = text;
  managementHistoryStatus.hidden = !text;
}

function invalidateManagementWork() {
  managementViewGeneration += 1;
  managementTaskGeneration += 1;
  historyOpenGeneration += 1;
}

function beginManagementTask() {
  const task = {
    generation: ++managementTaskGeneration,
    viewGeneration: managementViewGeneration,
    identityId: identityId.textContent.trim(),
    token,
    sessionGeneration: identitySessionGeneration,
  };
  return task;
}

function isCurrentManagementTask(task) {
  return managementDialog.open
    && !managementPanes.history.hidden
    && managementViewGeneration === task.viewGeneration
    && managementTaskGeneration === task.generation
    && identityId.textContent.trim() === task.identityId
    && token === task.token
    && identitySessionGeneration === task.sessionGeneration;
}

function reportManagementTaskResult(task, text, refreshList = false) {
  if (isCurrentManagementTask(task)) {
    setManagementHistoryStatus(text);
    return;
  }
  pendingManagementHistoryNotices.push({ identityId: task.identityId, text, refreshList });
}

document.addEventListener('click', (event) => {
  if (identityMenu.open && !identityMenu.contains(event.target)) identityMenu.open = false;
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') identityMenu.open = false;
});

function openManagementView(view, title) {
  const pane = managementPanes[view];
  if (!pane) return;
  if (view === 'history') clearManagementHistoryStatus();
  const leavingIdentityPane = !managementPanes.identity.hidden && view !== 'identity';
  if (leavingIdentityPane && !confirmAddedCodeDismissal()) return;
  invalidateManagementWork();
  identityMenu.open = false;
  for (const [name, candidate] of Object.entries(managementPanes)) candidate.hidden = name !== view;
  managementDialogTitle.textContent = title;
  if (!managementDialog.open) managementDialog.showModal();
  managementDialogTitle.focus();
  if (view === 'history' && pendingManagementHistoryNotices.length) {
    const identity = identityId.textContent.trim();
    const notices = pendingManagementHistoryNotices.filter(notice => notice.identityId === identity);
    pendingManagementHistoryNotices = pendingManagementHistoryNotices.filter(notice => notice.identityId !== identity);
    if (notices.length) {
      setManagementHistoryStatus(notices.map(notice => notice.text).join(' · '));
    }
  }
  if (view === 'history') refreshHistoryList();
}

document.querySelector('#menu-open-settings').addEventListener('click', () => openManagementView('settings', '연결 설정'));
document.querySelector('#menu-open-identity').addEventListener('click', () => openManagementView('identity', '신원 관리'));
document.querySelector('#menu-open-history').addEventListener('click', () => openManagementView('history', '대화 기록 관리'));
document.querySelector('#close-management-dialog').addEventListener('click', () => {
  if (confirmAddedCodeDismissal()) {
    invalidateManagementWork();
    managementDialog.close();
  }
});
managementDialog.addEventListener('cancel', (event) => {
  if (!confirmAddedCodeDismissal()) event.preventDefault();
  else invalidateManagementWork();
});
managementDialog.addEventListener('close', () => {
  invalidateManagementWork();
  clearManagementHistoryStatus();
  clearAddedCodeDisplay();
  if (!active.hidden) identityMenuToggle.focus();
});

function appendMessageBody(container, text) {
  const source = String(text);
  const urlPattern = /https?:\/\/[^\s<>"']+/gi;
  let cursor = 0;
  for (const match of source.matchAll(urlPattern)) {
    const start = match.index;
    const raw = match[0];
    let candidate = raw.replace(/[.,!?;:]+$/, '');
    while (/[)\]}]$/.test(candidate)) {
      const closing = candidate.at(-1);
      const opening = closing === ')' ? '(' : closing === ']' ? '[' : '{';
      const opens = [...candidate].filter((character) => character === opening).length;
      const closes = [...candidate].filter((character) => character === closing).length;
      if (closes <= opens) break;
      candidate = candidate.slice(0, -1);
    }
    let parsed;
    try { parsed = new URL(candidate); } catch (_) { parsed = null; }
    if (!parsed || !['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) continue;
    if (start > cursor) container.append(document.createTextNode(source.slice(cursor, start)));
    let link;
    if (activeNetworkMode === 'tor') {
      link = document.createElement('button');
      link.type = 'button';
      link.className = 'message-external-link';
      link.textContent = candidate;
      link.setAttribute('aria-label', `외부 브라우저에서 열기: ${candidate}`);
      link.addEventListener('click', () => {
        if (window.confirm('이 링크는 외부 브라우저에서 열립니다. 외부 브라우저가 Tor를 사용하지 않아 실제 IP 주소가 노출될 수 있습니다. 계속 여시겠습니까?')) {
          window.open(parsed.href, '_blank', 'noopener,noreferrer');
        }
      });
    } else {
      link = document.createElement('a');
      link.href = parsed.href;
      link.textContent = candidate;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
    }
    container.append(link);
    cursor = start + candidate.length;
  }
  if (cursor < source.length) container.append(document.createTextNode(source.slice(cursor)));
}

function clearReprotectSecrets() {
  document.querySelector('#history-reprotect-previous-code').value = '';
  document.querySelector('#history-reprotect-previous-password').value = '';
  document.querySelector('#history-reprotect-new-password').value = '';
  document.querySelector('#history-reprotect-new-password-confirm').value = '';
}

function clearReprotectState() {
  discardReprotectOutput();
  reprotectWork.begin();
  clearReprotectSecrets();
  reprotectSourceHandle = null;
  reprotectSourceName = '';
  const source = document.querySelector('#history-reprotect-source');
  if (source) source.textContent = '선택한 파일 없음';
  const save = document.querySelector('#history-reprotect-save');
  if (save) save.disabled = true;
}

function discardReprotectOutput() {
  if (reprotectOutput && reprotectOutput.transferId && token) {
    request('/api/history/backup-transfer', JSON.stringify({ action: 'cleanup', transferId: reprotectOutput.transferId })).catch(() => {});
  }
  reprotectOutput = null;
  reprotectPassword = '';
}

function show(view) {
  if (managementDialog.open && !confirmAddedCodeDismissal()) return false;
  if (view !== 'invite') invalidateInviteFlow();
  identityMenu.open = false;
  bridgeForm.hidden = view !== 'bridge';
  entry.hidden = view !== 'entry';
  created.hidden = view !== 'created';
  active.hidden = view !== 'active';
  inviteView.hidden = view !== 'invite';
  chatView.hidden = view !== 'chat';
  historyDetail.hidden = view !== 'history';
  syncChatReturnButton();
  if (managementDialog.open) {
    invalidateManagementWork();
    managementDialog.close();
  }
  if (view !== 'active') clearAddedCodeDisplay();
  return true;
}

function invalidateInviteFlow() {
  inviteFlowGeneration += 1;
  inviteCreationPending = false;
  roomCreationPending = false;
  document.querySelector('#create-invite').disabled = false;
  document.querySelector('#start-room').disabled = false;
}

function syncChatReturnButton() {
  returnToChat.hidden = active.hidden || !canReturnToChat;
}

document.querySelector('#brand-home').addEventListener('click', () => {
  const view = identityId.textContent.trim() ? 'active' : (token ? 'entry' : 'bridge');
  if (!show(view)) return;
  message.textContent = '';
  if (typeof window.scrollTo === 'function') window.scrollTo({ top: 0, behavior: 'auto' });
});

returnToChat.addEventListener('click', () => {
  if (!canReturnToChat || !operationId) return;
  show('chat');
});

async function request(path, body = '', session = token) {
  const headers = { 'Content-Type': 'text/plain;charset=UTF-8' };
  if (session) headers.Authorization = `Bearer ${session}`;
  const response = await fetch(path, { method: 'POST', headers, body, cache: 'no-store' });
  // 401 means the session itself ended (idle or lifetime expiry, a new connection code,
  // or logout). "Not logged in to an identity" is 412 and must not end the session.
  // A stale response for an older session (session !== token) is ignored.
  if (response.status === 401 && session && session === token) handleSessionExpired();
  return response;
}

// Everything that belongs to the current session, dropped when the session ends.
function leaveSession(notice) {
  token = null;
  stopPolling();
  operationId = null;
  sendingMessage = false;
  clearChatDrafts();
  sendStatus.textContent = '';
  sendStatus.hidden = true;
  chatText.value = '';
  resizeChatInput();
  lastPhase = '';
  updateSendButton();
  canReturnToChat = false;
  latestChatSnapshot = null;
  clearConversationMessages();
  sessionStorage.removeItem(operationKey);
  sessionStorage.removeItem(sessionKey);
  identityId.textContent = '';
  show('bridge');
  message.textContent = notice;
}

function handleSessionExpired() {
  identitySessionGeneration += 1;
  clearBackupImportState();
  chatViewGeneration += 1;
  pendingConfirmationFocus = null;
  leaveSession('세션이 끝났습니다. 터미널에 표시된 연결 코드를 입력하세요. 코드가 보이지 않으면 터미널에서 Enter를 눌러 새 코드를 발급받으세요.');
}

const backupTransferChunkBytes = 256 * 1024;

function bytesToBase64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + 0x8000, bytes.length)));
  }
  return btoa(binary);
}

async function backupTransferRequest(payload, session = token) {
  const response = await request('/api/history/backup-transfer', JSON.stringify(payload), session);
  if (!response.ok) throw new Error((await response.text()) || 'backup transfer failed');
  return response;
}

// Backup formats with weaker guarantees than ADBACK7/ADPACK3. The server enforces this
// list and refuses these formats unless `allowLegacy` is sent; this table only decides
// when to ask the user first.
const legacyBackupFormats = {
  'ADBACK2\0': {
    kind: 'ADBACK2 백업',
    risk: 'ADBACK2는 암호화 키가 백업 비밀번호에서만 유도되고 메시지에 서명이 없습니다. 비밀번호를 아는 사람은 상대가 보낸 것처럼 보이는 기록을 만들어 넣을 수 있습니다. 직접 만든 백업이 확실할 때만 가져오세요.',
  },
  'ADBACK6\0': {
    kind: 'ADBACK6 백업',
    risk: 'ADBACK6은 상대 공개 ID가 평문이며 비밀번호가 없는 경우 서로 다른 파일의 동일 순번 프레임을 구분하지 못할 수 있습니다.',
  },
  'ADPACK1\0': {
    kind: 'ADPACK1 묶음',
    risk: 'ADPACK1은 대화 순서·구성에 대한 묶음 인증이 없고, 안에 ADBACK2 같은 이전 형식 백업이 들어 있을 수 있습니다.',
  },
  'ADPACK2\0': {
    kind: 'ADPACK2 묶음',
    risk: 'ADPACK2는 대화 순서·구성에 대한 묶음 인증이 없습니다.',
  },
};

async function legacyBackupFormatOf(file) {
  const header = new Uint8Array(await file.slice(0, 8).arrayBuffer());
  return legacyBackupFormats[new TextDecoder().decode(header)] || null;
}

async function uploadBackupFile(file, isCurrent = () => true, session = token) {
  const begin = await backupTransferRequest({ action: 'upload-start' }, session);
  const { transferId } = await begin.json();
  try {
    if (!isCurrent()) throw new Error('backup transfer superseded');
    for (let offset = 0; offset < file.size; offset += backupTransferChunkBytes) {
      if (!isCurrent()) throw new Error('backup transfer superseded');
      const bytes = new Uint8Array(await file.slice(offset, offset + backupTransferChunkBytes).arrayBuffer());
      if (!isCurrent()) throw new Error('backup transfer superseded');
      const acknowledgement = await backupTransferRequest({
        action: 'upload-chunk', transferId, offset, data: bytesToBase64(bytes),
      }, session);
      const result = await acknowledgement.json();
      if (!isCurrent()) throw new Error('backup transfer superseded');
      if (result.offset !== offset + bytes.length) throw new Error('backup upload position mismatch');
    }
    return transferId;
  } catch (error) {
    await request('/api/history/backup-transfer', JSON.stringify({ action: 'cleanup', transferId }), session).catch(() => {});
    throw error;
  }
}

async function writeBackupTransfer(transferId, size, writable, isCurrent = () => true) {
  let offset = 0;
  while (offset < size) {
    if (!isCurrent()) throw new Error('backup transfer superseded');
    const response = await backupTransferRequest({ action: 'read', transferId, offset });
    const chunk = await response.json();
    if (!isCurrent()) throw new Error('backup transfer superseded');
    if (chunk.offset !== offset || chunk.transferId !== transferId || typeof chunk.data !== 'string') {
      throw new Error('invalid backup transfer chunk');
    }
    const binary = atob(chunk.data);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    if (!bytes.length || offset + bytes.length > size) throw new Error('invalid backup transfer length');
    await writable.write(bytes);
    offset += bytes.length;
    if (chunk.done !== (offset === size)) throw new Error('incomplete backup transfer');
  }
  if (size === 0) throw new Error('empty backup transfer');
}

async function saveBackupTransfer(action, payload, suggestedName, isCurrent = () => true, onRequestStarted = () => {}) {
  if (!window.showSaveFilePicker) {
    throw new Error('이 브라우저는 대용량 백업을 제한된 메모리로 저장하는 기능을 지원하지 않습니다. Chromium 기반 브라우저에서 다시 시도하세요.');
  }
  const outputHandle = await window.showSaveFilePicker({
    suggestedName,
    types: [{ description: '암호화 대화 백업', accept: { 'application/octet-stream': ['.adbak'] } }],
  });
  if (!isCurrent()) throw new Error('backup export superseded before request');
  onRequestStarted();
  const start = await backupTransferRequest({ action, ...payload });
  const transfer = await start.json();
  let writable = null;
  try {
    writable = await outputHandle.createWritable();
    await writeBackupTransfer(transfer.transferId, transfer.size, writable);
    await writable.close();
    writable = null;
  } catch (error) {
    if (writable) { try { await writable.abort(); } catch (_) { /* preserve the selected source file */ } }
    throw error;
  } finally {
    await request('/api/history/backup-transfer', JSON.stringify({ action: 'cleanup', transferId: transfer.transferId })).catch(() => {});
  }
  return transfer.size;
}

async function refreshIdentity() {
  const response = await request('/api/identity/status');
  if (response.status === 412) {
    identitySessionGeneration += 1;
    clearBackupImportState();
    pendingConfirmationFocus = null;
    show('entry');
    return false;
  }
  // The session ended; request() already returned to the connection-code screen.
  if (response.status === 401) return false;
  if (!response.ok) throw new Error('status failed');
  const currentIdentityId = await response.text();
  const previousIdentityId = identityId.textContent.trim();
  if (previousIdentityId !== currentIdentityId) {
    identitySessionGeneration += 1;
    clearBackupImportState();
    pendingConfirmationFocus = null;
  }
  if (previousIdentityId && previousIdentityId !== currentIdentityId) {
    clearChatDrafts();
    sendStatus.textContent = '';
    sendStatus.hidden = true;
    chatViewGeneration += 1;
    if (latestChatSnapshot && ['merge-queued', 'merging'].includes(latestChatSnapshot.historyRestoreState) && operationId) {
      rememberRestoreJob(operationId);
    }
    stopPolling();
    operationId = null;
    canReturnToChat = false;
    latestChatSnapshot = null;
    lastPhase = '';
    chatText.value = '';
    resizeChatInput();
    updateSendButton();
    sessionStorage.removeItem(operationKey);
    clearConversationMessages();
    chatStatus.textContent = '';
    document.querySelector('#history-restore-panel').hidden = true;
    setHistoryDeletionBusy(false);
  }
  identityId.textContent = currentIdentityId;
  await refreshNetworkSettings();
  show('active');
  await refreshHistoryList();
  resumeHistoryDeletions(currentIdentityId);
  const savedJob = getRestoreJob(currentIdentityId);
  if (savedJob && typeof savedJob.operationId === 'string') {
    if (sessionStorage.getItem(operationKey) !== savedJob.operationId) {
      await attachChat(savedJob.operationId);
    }
  }
  return true;
}

function readRestoreJobs() {
  try {
    const value = JSON.parse(sessionStorage.getItem(restoreJobKey) || '{}');
    if (value && value.jobs && typeof value.jobs === 'object') return value.jobs;
    if (value && typeof value.operationId === 'string' && typeof value.identityId === 'string') {
      const jobs = { [value.identityId]: value.operationId };
      sessionStorage.setItem(restoreJobKey, JSON.stringify({ jobs }));
      return jobs;
    }
  } catch (_) {}
  return {};
}

function getRestoreJob(ownerIdentityId) {
  const operationId = readRestoreJobs()[ownerIdentityId];
  return typeof operationId === 'string' ? { operationId, identityId: ownerIdentityId } : null;
}

function rememberRestoreJob(operationId) {
  const ownerIdentityId = identityId.textContent.trim();
  if (!operationId || !ownerIdentityId) return;
  const jobs = readRestoreJobs();
  jobs[ownerIdentityId] = operationId;
  sessionStorage.setItem(restoreJobKey, JSON.stringify({ jobs }));
}

function forgetRestoreJob(ownerIdentityId, expectedOperationId = null) {
  if (!ownerIdentityId) return;
  const jobs = readRestoreJobs();
  if (expectedOperationId && jobs[ownerIdentityId] !== expectedOperationId) return;
  delete jobs[ownerIdentityId];
  if (Object.keys(jobs).length) sessionStorage.setItem(restoreJobKey, JSON.stringify({ jobs }));
  else sessionStorage.removeItem(restoreJobKey);
}

function readHistoryDeletionJobs() {
  try {
    const value = JSON.parse(sessionStorage.getItem(historyDeleteJobKey) || '{}');
    return value && value.jobs && typeof value.jobs === 'object' ? value.jobs : {};
  } catch (_) { return {}; }
}

function rememberHistoryDeletion(job) {
  const jobs = readHistoryDeletionJobs();
  const ownerJobs = Array.isArray(jobs[job.identityId]) ? jobs[job.identityId] : [];
  if (!ownerJobs.some((item) => item.operationId === job.operationId)) ownerJobs.push(job);
  jobs[job.identityId] = ownerJobs;
  sessionStorage.setItem(historyDeleteJobKey, JSON.stringify({ jobs }));
}

function forgetHistoryDeletion(ownerIdentityId, operationId) {
  const jobs = readHistoryDeletionJobs();
  const remaining = (Array.isArray(jobs[ownerIdentityId]) ? jobs[ownerIdentityId] : [])
    .filter((job) => job.operationId !== operationId);
  if (remaining.length) jobs[ownerIdentityId] = remaining;
  else delete jobs[ownerIdentityId];
  if (Object.keys(jobs).length) sessionStorage.setItem(historyDeleteJobKey, JSON.stringify({ jobs }));
  else sessionStorage.removeItem(historyDeleteJobKey);
}

function setHistoryDeletionBusy(busy) {
  for (const selector of ['#delete-selected', '#delete-range', '#keep-recent', '#delete-conversation']) {
    document.querySelector(selector).disabled = busy;
  }
}

function newHistoryDeletionId() {
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}-${Math.random().toString(36).slice(2)}`;
}

function resumeHistoryDeletions(ownerIdentityId) {
  const jobs = readHistoryDeletionJobs();
  for (const job of Array.isArray(jobs[ownerIdentityId]) ? jobs[ownerIdentityId] : []) {
    pollHistoryDeletion(job);
  }
}

async function pollHistoryDeletion(job) {
  const pollerKey = `${job.identityId}:${job.operationId}`;
  if (historyDeletionPollers.has(pollerKey)) return;
  historyDeletionPollers.add(pollerKey);
  if (identityId.textContent.trim() === job.identityId) {
    setHistoryDeletionBusy(true);
    message.textContent = '기록 삭제를 진행 중입니다. 완료 상태를 확인하고 있습니다.';
  }
  try {
    while (identityId.textContent.trim() === job.identityId) {
      let response;
      try {
        response = await request('/api/history/delete-status', job.operationId);
      } catch (_) {
        if (identityId.textContent.trim() !== job.identityId) return;
        await new Promise((resolve) => setTimeout(resolve, 500));
        continue;
      }
      if (identityId.textContent.trim() !== job.identityId) return;
      if (response.status === 404) {
        forgetHistoryDeletion(job.identityId, job.operationId);
        message.textContent = '삭제 작업 결과를 찾을 수 없습니다. 프로그램이 재시작됐거나 작업이 만료됐을 수 있습니다.';
        break;
      }
      if (!response.ok) {
        await new Promise((resolve) => setTimeout(resolve, 500));
        continue;
      }
      const snapshot = await response.json();
      if (identityId.textContent.trim() !== job.identityId) return;
      if (snapshot.state === 'queued' || snapshot.state === 'running') {
        message.textContent = '기록 삭제를 진행 중입니다. 다른 대화 작업은 계속 사용할 수 있습니다.';
        await new Promise((resolve) => setTimeout(resolve, 300));
        continue;
      }
      forgetHistoryDeletion(job.identityId, job.operationId);
      if (snapshot.state === 'completed') {
        if (selectedHistoryPeer.toLowerCase() === job.peerId.toLowerCase()) await reloadHistoryDetail();
        if (identityId.textContent.trim() === job.identityId) {
          message.textContent = '기록 삭제를 완료했습니다.';
        }
      } else {
        message.textContent = snapshot.error || '기록을 삭제하지 못했습니다. 기록은 보존되었습니다.';
      }
      break;
    }
  } finally {
    historyDeletionPollers.delete(pollerKey);
    if (identityId.textContent.trim() === job.identityId) {
      const remaining = readHistoryDeletionJobs()[job.identityId] || [];
      setHistoryDeletionBusy(remaining.length > 0);
    }
  }
}

async function refreshNetworkSettings() {
  const response = await request('/api/settings/get');
  if (!response.ok) throw new Error('settings unavailable');
  const settings = await response.json();
  activeNetworkMode = settings.activeMode === 'tor' ? 'tor' : 'general';
  const modeChoice = document.querySelector('#network-mode-choice');
  const torAddress = document.querySelector('#tor-socks-address');
  const notificationChoice = document.querySelector('#notifications-enabled');
  const relayList = document.querySelector('#relay-list');
  const status = document.querySelector('#settings-status');
  modeChoice.value = settings.savedMode;
  torAddress.value = settings.socks || '127.0.0.1:9050';
  notificationChoice.checked = settings.notifications;
  relayList.value = settings.savedRelays.join('\n');
  const activeRelays = Array.isArray(settings.activeRelays)
    ? settings.activeRelays
    : (settings.activeRelay ? [settings.activeRelay] : []);
  document.querySelector('#active-relay').textContent = `현재 실행 설정 relay 목록: ${activeRelays.join(', ') || '없음'} · 연결 가능한 목록의 relay 경로를 사용합니다.`;
  document.querySelector('#tor-settings').hidden = modeChoice.value !== 'tor';
  document.querySelector('#network-mode').textContent = settings.activeMode === 'tor'
    ? `현재 연결: Tor SOCKS (${settings.activeSocks}) · SOCKS 서비스가 Tor인지 앱에서 확인하지 않으며, 외부 브라우저의 네트워크 경로도 제어하지 않습니다.`
    : '현재 연결: 일반 연결 · relay에 실제 IP가 보일 수 있습니다.';
  status.textContent = settings.restartRequired
    ? '저장된 연결 설정이 실행 중인 설정과 다릅니다. 터미널에서 프로그램을 종료하고 다시 실행하세요.'
    : '';
}

async function refreshHistoryList(isCurrent = () => true) {
  const generation = ++historyListGeneration;
  const requestedIdentityId = identityId.textContent.trim();
  const requestedToken = token;
  const requestedSessionGeneration = identitySessionGeneration;
  const ownsList = () => isCurrent()
    && generation === historyListGeneration
    && identityId.textContent.trim() === requestedIdentityId
    && token === requestedToken
    && identitySessionGeneration === requestedSessionGeneration;
  if (!ownsList()) return 'stale';
  historyList.replaceChildren();
  historySummaries = [];
  let items;
  try {
    const response = await request('/api/history/list');
    if (!ownsList()) return 'stale';
    if (!response.ok) throw new Error('history list unavailable');
    items = await response.json();
  } catch (_) {
    if (!ownsList()) return 'stale';
    const error = document.createElement('p');
    error.className = 'meta';
    error.textContent = '대화 기록 목록을 불러오지 못했습니다.';
    historyList.append(error);
    return 'failed';
  }
  if (!ownsList()) return 'stale';
  historySummaries = items;
  verifiedPeers = new Set(items.filter(item => item.verified).map(item => item.peerId));
  for (const item of items) {
    const row = document.createElement('div');
    row.className = 'history-bundle-row';
    const checkLabel = document.createElement('label');
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.dataset.bundlePeerId = item.peerId;
    checkLabel.append(check, document.createTextNode(' 백업 선택'));
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'history-item';
    button.dataset.peerId = item.peerId;
    const label = document.createElement('span');
    label.textContent = `대화 ${item.peerId.slice(0, 12)}`;
    const details = document.createElement('small');
    const lastMessage = item.lastMessage ? formatTime(item.lastMessage) : '메시지 없음';
    details.textContent = `${item.messageCount}개 메시지 · ${lastMessage} · ${item.verified ? '상대 확인 기록 있음' : '상대 확인 필요'}`;
    button.append(label, details);
    button.addEventListener('click', () => {
      const taskGeneration = ++managementTaskGeneration;
      const openGeneration = ++historyOpenGeneration;
      const requestedViewGeneration = managementViewGeneration;
      const requestedIdentityId = identityId.textContent.trim();
      const requestedToken = token;
      const requestedSessionGeneration = identitySessionGeneration;
      const ownsManagementView = () => managementDialog.open
        && !managementPanes.history.hidden
        && managementViewGeneration === requestedViewGeneration
        && managementTaskGeneration === taskGeneration
        && historyOpenGeneration === openGeneration
        && identityId.textContent.trim() === requestedIdentityId
        && token === requestedToken
        && identitySessionGeneration === requestedSessionGeneration;
      clearManagementHistoryStatus();
      openHistory(item.peerId, ownsManagementView, setManagementHistoryStatus).catch(() => {
        if (ownsManagementView()) setManagementHistoryStatus('대화 기록을 열지 못했습니다.');
      });
    });
    row.append(checkLabel, button);
    historyList.append(row);
  }
  filterHistoryList();
  if (!items.length) {
    const empty = document.createElement('p');
    empty.className = 'meta';
    empty.textContent = '저장된 대화가 없습니다.';
    historyList.append(empty);
  } else if (!historyList.querySelector('button:not([hidden])')) {
    const empty = document.createElement('p');
    empty.className = 'meta';
    empty.textContent = '검색 결과가 없습니다.';
    historyList.append(empty);
  }
  return 'success';
}

function filterHistoryList() {
  const query = historyFilter.value.trim().toLowerCase();
  for (const item of historyList.querySelectorAll('button[data-peer-id]')) {
    item.hidden = !item.dataset.peerId.toLowerCase().includes(query);
    const row = item.closest('.history-bundle-row');
    if (row) row.hidden = item.hidden;
  }
}

function renderHistoryMessages() {
  const query = messageFilter.value.trim().toLocaleLowerCase();
  historyMessages.replaceChildren();
  for (const item of selectedHistoryMessages) {
    if (query && !item.text.toLocaleLowerCase().includes(query)) continue;
    const card = document.createElement('article');
    card.className = `entry${item.sender === '나' ? ' mine' : ''}${isSystemSender(item.sender) ? ' system' : ''}`;
    const selection = document.createElement('label');
    selection.className = 'message-select';
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.checked = selectedHistoryIndices.has(item.index);
    checkbox.addEventListener('change', () => {
      if (checkbox.checked) selectedHistoryIndices.add(item.index);
      else selectedHistoryIndices.delete(item.index);
      updateSelectionCount();
    });
    selection.append(checkbox, document.createTextNode('삭제 선택'));
    const time = document.createElement('time');
    time.dateTime = new Date(item.time * 1000).toISOString();
    time.textContent = `${formatTime(item.time)} [${item.sender}]`;
    const body = document.createElement('div');
    appendMessageBody(body, item.text);
    card.append(selection, time);
    if (item.signed === false && !isSystemSender(item.sender)) {
      const unsigned = document.createElement('small');
      unsigned.className = 'unsigned-note';
      unsigned.textContent = '서명 없음 · 미검증';
      card.append(unsigned);
    }
    card.append(body);
    historyMessages.append(card);
  }
  if (!historyMessages.childElementCount) {
    const empty = document.createElement('p');
    empty.className = 'meta';
    empty.textContent = query ? '검색 결과가 없습니다.' : '저장된 메시지가 없습니다.';
    historyMessages.append(empty);
  }
}

function updateSelectionCount() {
  document.querySelector('#selection-count').textContent = selectedHistoryIndices.size
    ? `${selectedHistoryIndices.size}개 메시지 선택됨`
    : '선택한 메시지 없음';
}

async function openHistory(peerId, isCurrent = () => true, reportLoadError = null) {
  if (!isCurrent()) return false;
  selectedHistoryPeer = peerId;
  selectedHistoryIndices.clear();
  historyCursorStack = [null];
  historyNextCursor = null;
  historyPageVersion = null;
  document.querySelector('#history-peer').textContent = peerId;
  document.querySelector('#contact-reconnect').hidden = !verifiedPeers.has(peerId);
  document.querySelector('#contact-export').hidden = !verifiedPeers.has(peerId);
  messageFilter.value = '';
  if (!(await loadHistoryPage(null, isCurrent, reportLoadError)) || !isCurrent()) return false;
  show('history');
  return true;
}

async function loadHistoryPage(cursor, isCurrent = () => true, reportLoadError = null) {
  const requestedIdentityId = identityId.textContent.trim();
  const requestedPeerId = selectedHistoryPeer;
  const ownsPage = () => isCurrent()
    && identityId.textContent.trim() === requestedIdentityId
    && selectedHistoryPeer === requestedPeerId;
  const reportError = (text) => {
    if (!ownsPage()) return;
    if (reportLoadError) reportLoadError(text);
    else message.textContent = text;
  };
  if (!ownsPage()) return false;
  let page;
  try {
    const response = await request('/api/history/messages', JSON.stringify({
      peerId: requestedPeerId,
      cursor,
      limit: historyPageSize,
    }));
    if (!ownsPage()) return false;
    if (response.status === 409) {
      reportError('기록이 바뀌어 선택을 적용할 수 없습니다. 다시 불러와 선택을 갱신하세요.');
      document.querySelector('#history-page-reload').disabled = false;
      return false;
    }
    if (!response.ok) {
      reportError('대화 기록을 열지 못했습니다.');
      return false;
    }
    page = await response.json();
  } catch (_) {
    reportError('대화 기록을 열지 못했습니다.');
    return false;
  }
  if (!ownsPage()) return false;
  selectedHistoryMessages = page.messages;
  historyPageVersion = page.version;
  historyNextCursor = page.nextCursor;
  const index = historyCursorStack.length - 1;
  document.querySelector('#history-page-prev').disabled = index === 0;
  document.querySelector('#history-page-next').disabled = !historyNextCursor;
  document.querySelector('#history-page-status').textContent = `현재 페이지 ${selectedHistoryMessages.length}개 메시지 · 검색은 현재 페이지에만 적용됩니다.`;
  updateSelectionCount();
  renderHistoryMessages();
  return true;
}

function stopPolling() {
  pollGeneration += 1;
  if (pollTimer) clearTimeout(pollTimer);
  pollTimer = null;
}

// Entries that describe the conversation or the connection itself, not something a person
// wrote. They are shown apart from messages and are never marked signed or unsigned.
const systemSenders = {
  '신원 변경': '신원 변경 안내',
  '시스템': '연결 상태 안내',
};

function isSystemSender(sender) {
  return Object.prototype.hasOwnProperty.call(systemSenders, sender);
}

function formatTime(seconds) {
  const date = new Date(seconds * 1000);
  const pad = (value) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function formatChatDate(date) {
  const pad = (value) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

function resizeChatInput() {
  chatText.style.height = 'auto';
  const contentHeight = Number(chatText.scrollHeight) || 48;
  const height = Math.min(Math.max(contentHeight, 48), 160);
  chatText.style.height = `${height}px`;
  chatText.style.overflowY = contentHeight > 160 ? 'auto' : 'hidden';
}

function updateSendButton() {
  sendForm.querySelector('button').disabled = lastPhase !== 'connected'
    || sendingMessage || !chatText.value.trim();
}

function resetRenderedMessages() {
  conversation.replaceChildren();
  messageCursor = 0;
  messageWindowStart = 0;
  renderedMessages = [];
  messagesDetached = false;
  lastRenderedMessageDate = null;
  lastRenderedMessageSender = '';
}

function clearConversationMessages() {
  transcriptGeneration += 1;
  // A page still in flight for the old transcript must not delay the next one.
  transcriptRequest = null;
  resetRenderedMessages();
  messageEpoch = null;
}

function formatChatClock(date) {
  const pad = (value) => String(value).padStart(2, '0');
  return `${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function messageTimestamp(item) {
  const timestamp = Number.isFinite(item.time) ? new Date(item.time * 1000) : null;
  return timestamp && Number.isFinite(timestamp.getTime()) ? timestamp : null;
}

function createDateDivider(timestamp) {
  const divider = document.createElement('div');
  divider.className = 'message-date-divider';
  divider.setAttribute('role', 'separator');
  divider.textContent = `${timestamp.getFullYear()}년 ${timestamp.getMonth() + 1}월 ${timestamp.getDate()}일`;
  return divider;
}

function entryClassName(item, continuation) {
  return `entry${item.sender === '나' ? ' mine' : ''}${isSystemSender(item.sender) ? ' system' : ''} ${continuation ? 'group-continuation' : 'group-start'}`;
}

function continuesGroup(item, localDate, previousDate, previousSender) {
  return !isSystemSender(item.sender) && Boolean(localDate)
    && localDate === previousDate
    && item.sender === previousSender;
}

// Builds one message, given the date and sender shown before it.
function createMessage(item, previousDate, previousSender) {
  const timestamp = messageTimestamp(item);
  const localDate = timestamp ? formatChatDate(timestamp) : null;
  const isSystem = isSystemSender(item.sender);
  const divider = localDate && previousDate && localDate !== previousDate
    ? createDateDivider(timestamp) : null;
  const card = document.createElement('article');
  card.className = entryClassName(item, continuesGroup(item, localDate, previousDate, previousSender));
  card.setAttribute('aria-label', isSystem ? systemSenders[item.sender] : item.sender === '나' ? '내가 보낸 메시지' : `${item.sender}가 보낸 메시지`);
  if (timestamp) {
    const time = document.createElement('time');
    time.dateTime = timestamp.toISOString();
    time.title = formatTime(item.time);
    time.textContent = formatChatClock(timestamp);
    time.setAttribute('aria-label', `${formatChatClock(timestamp)} · ${item.sender}`);
    card.append(time);
  }
  const body = document.createElement('div');
  appendMessageBody(body, item.text);
  card.append(body);
  return {
    item, card, divider,
    date: localDate || previousDate,
    sender: isSystem || !localDate ? '' : item.sender,
  };
}

function messageNodes(rendered) {
  return rendered.divider ? [rendered.divider, rendered.card] : [rendered.card];
}

function dropRenderedMessages(from, count) {
  for (const rendered of renderedMessages.splice(from, count)) {
    for (const node of messageNodes(rendered)) node.remove();
  }
}

// Old messages are not news: keep a screen reader from reading them out as they load.
function silenceConversation() {
  conversation.setAttribute('aria-live', 'off');
  clearTimeout(announceTimer);
  announceTimer = setTimeout(() => conversation.setAttribute('aria-live', 'polite'), 100);
}

function transcriptAtBottom() {
  return conversation.scrollHeight === 0
    || conversation.scrollHeight - conversation.scrollTop - conversation.clientHeight <= 80;
}

// Adds messages at the end of the window. `follow` scrolls to them; otherwise the reader
// stays where they are.
function appendMessages(items, follow = transcriptAtBottom()) {
  for (const item of items) {
    const rendered = createMessage(item, lastRenderedMessageDate, lastRenderedMessageSender);
    for (const node of messageNodes(rendered)) conversation.append(node);
    renderedMessages.push(rendered);
    messageCursor += 1;
    lastRenderedMessageDate = rendered.date;
    lastRenderedMessageSender = rendered.sender;
  }
  if (items.length && ['failed', 'disconnected', 'closed'].includes(latestChatSnapshot?.phase)) {
    // Shown before scrolling: a hidden element cannot be scrolled.
    conversation.hidden = false;
    chatView.dataset.chatBody = 'messages';
  }
  const excess = renderedMessages.length - maxRenderedMessages;
  if (excess > 0) {
    const heightBefore = follow ? 0 : conversation.scrollHeight;
    dropRenderedMessages(0, excess);
    messageWindowStart += excess;
    const first = renderedMessages[0];
    first.card.className = entryClassName(first.item, false);
    if (!follow) conversation.scrollTop += conversation.scrollHeight - heightBefore;
  }
  if (items.length && follow) conversation.scrollTop = conversation.scrollHeight;
}

// Adds an older page above the window without moving what the reader is looking at.
function prependMessages(items) {
  if (!items.length) return;
  const heightBefore = conversation.scrollHeight;
  const topBefore = conversation.scrollTop;
  silenceConversation();
  let date = null;
  let sender = '';
  const older = items.map((item) => {
    const rendered = createMessage(item, date, sender);
    ({ date, sender } = rendered);
    return rendered;
  });
  // The former first message may now continue a group, and a new day may start below.
  const first = renderedMessages[0];
  if (first) {
    const continuation = continuesGroup(first.item, first.date, date, sender);
    first.card.className = entryClassName(first.item, continuation);
  }
  const dated = renderedMessages.find((rendered) => messageTimestamp(rendered.item));
  if (dated && !dated.divider && date && dated.date !== date) {
    dated.divider = createDateDivider(messageTimestamp(dated.item));
    dated.card.before(dated.divider);
  }
  conversation.prepend(...older.flatMap(messageNodes));
  renderedMessages = older.concat(renderedMessages);
  messageWindowStart -= items.length;
  conversation.scrollTop = topBefore + conversation.scrollHeight - heightBefore;
  const excess = renderedMessages.length - maxRenderedMessages;
  if (excess > 0) {
    dropRenderedMessages(maxRenderedMessages, excess);
    messageCursor -= excess;
    messagesDetached = true;
    const last = renderedMessages[renderedMessages.length - 1];
    lastRenderedMessageDate = last.date;
    lastRenderedMessageSender = last.sender;
  }
}

async function fetchMessages(ownerOperationId, start) {
  const response = await request('/api/chat/messages', `${ownerOperationId}\n${start}`);
  if (!response.ok) throw new Error('messages unavailable');
  return response.json();
}

// Page loads run one at a time, so that each one starts from a settled window.
function holdTranscript(load) {
  const settled = load.catch(() => {}).then(() => {
    if (transcriptRequest === settled) transcriptRequest = null;
  });
  transcriptRequest = settled;
  return load;
}

// Fetches until the newest of `count` messages is shown. The first load, and a reader who
// follows the chat and is more than a page behind, jump straight to the newest page.
async function loadLatestMessages(count, isCurrent) {
  while (transcriptRequest && isCurrent()) await transcriptRequest;
  if (isCurrent()) await holdTranscript(loadLatestPages(count, isCurrent));
}

async function loadLatestPages(count, isCurrent) {
  const ownerOperationId = operationId;
  let mayJump = true;
  while (messageCursor < count) {
    if (messagesDetached) return;
    const following = transcriptAtBottom();
    if (!following && renderedMessages.length >= maxRenderedMessages) {
      messagesDetached = true;
      return;
    }
    const jump = mayJump && count - messageCursor > messagePageSize
      && (following || !renderedMessages.length);
    const start = jump ? count - messagePageSize : messageCursor;
    const generation = transcriptGeneration;
    const items = await fetchMessages(ownerOperationId, start);
    if (!isCurrent() || generation !== transcriptGeneration) return;
    if (!items.length) {
      if (!jump) return;
      // The count includes entries that are not in the history, such as connection notices.
      // With a page or more of them there is nothing to jump to, so read on from here.
      mayJump = false;
      continue;
    }
    // The reader may have scrolled while the page was on its way.
    const follow = transcriptAtBottom();
    if (jump) {
      if (!follow && renderedMessages.length) continue;
      if (renderedMessages.length) silenceConversation();
      resetRenderedMessages();
      messageCursor = messageWindowStart = start;
      appendMessages(items, true);
    } else {
      appendMessages(follow ? items : items.slice(0, maxRenderedMessages - renderedMessages.length), follow);
    }
  }
}

// Loads the page next to the window when the reader reaches that end of it.
async function loadAdjacentMessages() {
  if (transcriptRequest || conversation.hidden || !operationId) return;
  const older = conversation.scrollTop < 400 && messageWindowStart > 0;
  if (!older && !(messagesDetached && transcriptAtBottom())) return;
  const generation = transcriptGeneration;
  const start = older ? Math.max(0, messageWindowStart - messagePageSize) : messageCursor;
  const load = fetchMessages(operationId, start).then((items) => {
    if (generation !== transcriptGeneration) return;
    if (older) {
      prependMessages(items.slice(0, messageWindowStart - start));
      return;
    }
    silenceConversation();
    appendMessages(items, false);
    if (items.length < messagePageSize || messageCursor >= (latestChatSnapshot?.messageCount || 0)) {
      messagesDetached = false;
    }
  });
  // The next scroll, wheel or key press tries again.
  await holdTranscript(load).catch(() => {});
}

// Takes a reader who is away in older messages back to the newest one.
async function showLatestMessages() {
  const generation = transcriptGeneration;
  // A jump clears the window but not the transcript, so the generation still matches.
  const isCurrent = () => generation === transcriptGeneration;
  // A page already on its way would take the window away again.
  while (transcriptRequest && isCurrent()) await transcriptRequest;
  if (!isCurrent()) return;
  messagesDetached = false;
  conversation.scrollTop = conversation.scrollHeight;
  await loadLatestMessages(latestChatSnapshot?.messageCount || 0, isCurrent).catch(() => {
    if (isCurrent()) messagesDetached = true;
  });
}

conversation.addEventListener('scroll', loadAdjacentMessages, { passive: true });
// At the very top or bottom, scrolling further raises no scroll event.
conversation.addEventListener('wheel', loadAdjacentMessages, { passive: true });
conversation.addEventListener('keydown', (event) => {
  if (event.key === 'End' && messagesDetached) {
    event.preventDefault();
    showLatestMessages();
  } else {
    loadAdjacentMessages();
  }
});

function setTextIfChanged(element, text) {
  if (element.textContent !== text) element.textContent = text;
}

function updateChatView(snapshot) {
  const previousPhase = lastPhase;
  const focusedElement = document.activeElement;
  latestChatSnapshot = snapshot;
  const phase = snapshot.phase || 'connecting';
  const terminal = ['failed', 'disconnected', 'closed'].includes(phase);
  chatView.dataset.phase = phase;
  canReturnToChat = Boolean(operationId)
    && !terminal;
  syncChatReturnButton();
  if (messageEpoch !== snapshot.messageEpoch) {
    clearConversationMessages();
    messageEpoch = snapshot.messageEpoch;
  }
  const labels = {
    connecting: 'relay에 연결하고 상대를 찾는 중입니다.',
    verification: '상대 공개 키와 지문을 별도 경로로 비교하세요.',
    confirming: '상대 확인 응답을 기다리는 중입니다.',
    connected: '대화 연결이 활성화되었습니다.',
    disconnected: snapshot.error || '연결이 끊겼습니다.',
    failed: snapshot.error || '연결에 실패했습니다.',
    closed: '연결이 종료되었습니다.'
  };
  const titles = {
    connecting: '대화 연결',
    verification: '대화 연결',
    confirming: '대화 연결',
    connected: '대화',
    disconnected: '대화',
    failed: '대화',
    closed: '대화'
  };
  setTextIfChanged(document.querySelector('#chat-title'), titles[phase] || '대화 연결');
  setTextIfChanged(chatStatus, labels[phase] || snapshot.error || '연결 상태를 확인하는 중입니다.');
  const deliveryStatus = document.querySelector('#delivery-status');
  const deliveryLabels = {
    pending: `relay 접수 확인 대기 중${snapshot.pendingSends > 1 ? ` (${snapshot.pendingSends}건)` : ''}. 상대방의 수신이나 저장은 확인되지 않습니다.`,
    accepted: 'relay가 이벤트를 수락했습니다. 상대방의 수신이나 저장을 뜻하지 않습니다.',
    rejected: 'relay가 이벤트를 거부했습니다. 상대방에게 전달되지 않았습니다.',
    unknown: '마지막 메시지의 전달 결과를 확인할 수 없습니다. 로컬 기록을 확인하고 다시 보낼 때는 중복 가능성을 고려하세요.'
  };
  setTextIfChanged(deliveryStatus, snapshot.pendingSends > 0
    ? `relay 접수 확인 대기 중 (${snapshot.pendingSends}건). 상대방의 수신이나 저장은 확인되지 않습니다.`
    : deliveryLabels[snapshot.relayAck] || '');
  deliveryStatus.hidden = !deliveryStatus.textContent;
  storageStatus.hidden = !snapshot.storageError;
  setTextIfChanged(storageStatus, snapshot.storageError ? `이 기기의 기록 처리·저장 상태: ${snapshot.storageError}` : '');
  const transitionPanel = document.querySelector('#identity-transition-panel');
  const previousIds = snapshot.identityTransition || [];
  const transitionKey = `${snapshot.peerId || ''}:${previousIds.join(',')}`;
  const eligibleHistories = historySummaries.filter(item =>
    item.verified && item.peerId !== snapshot.peerId && previousIds.includes(item.peerId),
  );
  transitionPanel.hidden = snapshot.phase !== 'connected'
    || !previousIds.length
    || transitionKey === dismissedTransitionKey;
  if (!transitionPanel.hidden) {
    const select = document.querySelector('#identity-transition-choice');
    if (select.dataset.transitionKey !== transitionKey) {
      select.replaceChildren();
      for (const item of eligibleHistories) {
        const option = document.createElement('option');
        option.value = item.peerId;
        option.textContent = `확인된 대화 ${item.peerId.slice(0, 12)} · ${item.messageCount}개 기록`;
        select.append(option);
      }
      select.dataset.transitionKey = transitionKey;
    }
    document.querySelector('#identity-transition-copy').textContent = eligibleHistories.length
      ? `상대가 이전 신원 ID ${eligibleHistories.map(item => item.peerId.slice(0, 12)).join(', ')}를 제시했습니다. 이 주장은 동일 인물의 증명이 아닙니다. 새 지문을 별도 연락 수단으로 확인했고, 기존 대화를 이어갈 기록이 맞는 경우에만 선택하세요.`
      : `상대가 이전 신원 ID ${previousIds.map(id => id.slice(0, 12)).join(', ')}를 제시했지만, 이 기기에서 일치하는 확인 기록을 찾지 못했습니다. 별도 대화로 계속할 수 있습니다.`;
    document.querySelector('#identity-transition-accept').disabled = eligibleHistories.length === 0;
    document.querySelector('#identity-transition-dismiss').dataset.transitionKey = transitionKey;
  }
  const restoreOffer = snapshot.historyRestoreOffer || [];
  const restoreState = snapshot.historyRestoreState || 'idle';
  const restorePanel = document.querySelector('#history-restore-panel');
  const restoreStatus = document.querySelector('#history-restore-status');
  const restorePreview = document.querySelector('#history-restore-preview');
  const restoreKey = `${snapshot.historyRestoreStatus || ''}:${snapshot.historyRestoreOfferCount || 0}:${snapshot.historyRestoreLegacyCount || 0}:${restoreOffer.map(item => `${item.time}:${item.sender}:${item.text}`).join('|')}`;
  const merging = ['merge-queued', 'merging'].includes(restoreState);
  const restoreTerminal = ['completed', 'failed'].includes(restoreState);
  restorePanel.hidden = (snapshot.phase !== 'connected' && !snapshot.historyRestoreCleanupError && !merging && !restoreTerminal)
    || (!snapshot.historyRestoreInProgress && !restoreOffer.length && !snapshot.historyRestoreStatus);
  let restoreStatusText = merging
    ? (snapshot.historyRestoreStatus || '최종 병합 중입니다. 대화 기록 저장은 잠금 때문에 잠시 대기할 수 있습니다. 연결 종료 후에도 계속됩니다.')
    : snapshot.historyRestoreInProgress
      ? `상대 기록을 받는 중입니다: ${snapshot.historyRestoreReceived || 0} / ${snapshot.historyRestoreTotal || 0}. 동의 전에는 로컬 기록을 변경하지 않습니다.`
      : snapshot.historyRestoreStatus || '';
  if (snapshot.historyRestoreCleanupError) {
    restoreStatusText += ` 임시 기록 정리 실패: ${snapshot.historyRestoreCleanupError}`;
  }
  setTextIfChanged(restoreStatus, restoreStatusText);
  document.querySelector('#history-restore-request').disabled = snapshot.phase !== 'connected'
    || snapshot.historyRestoreInProgress || (snapshot.historyRestoreOfferCount || 0) > 0
    || !['idle', 'failed', 'completed'].includes(restoreState);
  const canAcceptTransfer = restoreState === 'awaiting-transfer-consent'
    && snapshot.phase === 'connected'
    && !snapshot.historyRestoreInProgress;
  const canAcceptMerge = restoreState === 'awaiting-merge-consent'
    && snapshot.phase === 'connected'
    && !snapshot.historyRestoreInProgress
    && (snapshot.historyRestoreOfferCount || 0) > 0;
  document.querySelector('#history-restore-accept').disabled = !canAcceptTransfer && !canAcceptMerge;
  document.querySelector('#history-restore-accept').textContent = restoreState === 'awaiting-merge-consent'
    ? '제안된 기록 병합' : '전송 동의';
  document.querySelector('#history-restore-decline').disabled = ['idle', 'failed', 'completed', 'merging', 'merge-queued'].includes(restoreState);
  document.querySelector('#history-restore-decline').textContent = snapshot.historyRestoreInProgress
    ? (restoreState === 'estimating' ? '예상 확인 취소' : '전송 취소')
    : (restoreState === 'awaiting-transfer-consent' ? '전송 거부' : '복원 거부');
  if (restorePreview.dataset.offerKey !== restoreKey) {
    restorePreview.replaceChildren();
    for (const item of restoreOffer) {
      const row = document.createElement('article');
      row.className = 'entry';
      const header = document.createElement('small');
      header.textContent = `${formatTime(item.time)} · ${item.sender} · ${item.signed ? '서명 확인됨' : '기존 서명 없음'}`;
      const text = document.createElement('div');
      text.textContent = item.text;
      row.append(header, text);
      restorePreview.append(row);
    }
    if ((snapshot.historyRestoreOfferCount || 0) > restoreOffer.length) {
      const more = document.createElement('p');
      more.className = 'meta';
      more.textContent = `미리 보기는 ${restoreOffer.length}개입니다. 동의하면 총 ${snapshot.historyRestoreOfferCount}개를 모두 가져옵니다.`;
      restorePreview.append(more);
    }
    restorePreview.dataset.offerKey = restoreKey;
  }
  verification.hidden = phase !== 'verification';
  document.querySelector('#history-restore-request').hidden = phase !== 'connected';
  const hasMessages = messageCursor > 0;
  conversation.hidden = phase !== 'connected' && !(terminal && hasMessages);
  chatView.dataset.chatBody = hasMessages ? 'messages' : (chatText.value ? 'draft' : 'none');
  chatView.dataset.workflowVisible = String(!verification.hidden || !transitionPanel.hidden || !restorePanel.hidden);
  sendForm.hidden = phase !== 'connected' && !(terminal && Boolean(chatText.value));
  if (phase === 'verification' && lastPhase !== 'verification') {
    document.querySelector('#peer-id').textContent = snapshot.peerId || '';
    document.querySelector('#fingerprint').textContent = snapshot.fingerprint || '';
    document.querySelector('#confirmation-code').textContent = snapshot.confirmationCode || '';
    document.querySelector('#confirm-peer').disabled = false;
  }
  if (phase === 'confirming') document.querySelector('#confirm-peer').disabled = true;
  const confirmPeer = document.querySelector('#confirm-peer');
  const phaseChanged = phase !== previousPhase;
  if (!chatView.hidden && phaseChanged && previousPhase === 'verification'
    && phase === 'confirming'
    && (focusedElement === confirmPeer
      || (pendingConfirmationFocus?.operationId === operationId
        && pendingConfirmationFocus.viewGeneration === chatViewGeneration
        && focusedElement === document.body))) {
    chatStatus.focus();
  } else if (!chatView.hidden && phaseChanged && phase === 'connected'
    && ['connecting', 'verification', 'confirming'].includes(previousPhase)
    && (focusedElement === document.body || focusedElement === chatStatus
      || focusedElement === document.querySelector('#chat-title') || focusedElement === confirmPeer)) {
    chatText.focus();
  }
  if (phaseChanged && ['confirming', 'connected', 'failed', 'disconnected', 'closed'].includes(phase)) {
    pendingConfirmationFocus = null;
  }
  if (terminal && !merging) {
    stopPolling();
  }
  lastPhase = phase;
  updateSendButton();
}

async function pollChat() {
  if (!operationId) return;
  const polledOperationId = operationId;
  const polledIdentityId = identityId.textContent.trim();
  let polledGeneration = pollGeneration;
  let messagesFailed = false;
  const isCurrentPoll = () => pollGeneration === polledGeneration
    && operationId === polledOperationId
    && identityId.textContent.trim() === polledIdentityId;
  let missingRestoreJob = false;
  try {
    const response = await request('/api/chat/status', polledOperationId);
    if (!isCurrentPoll()) return;
    if (!response.ok) {
      if (response.status === 404) {
        if (!isCurrentPoll()) return;
        canReturnToChat = false;
        syncChatReturnButton();
        forgetRestoreJob(polledIdentityId, polledOperationId);
        chatStatus.textContent = '복원 작업을 찾을 수 없습니다. 프로그램이 재시작됐거나 작업이 만료됐을 수 있습니다.';
        missingRestoreJob = true;
      }
      throw new Error('status unavailable');
    }
    const snapshot = await response.json();
    if (!isCurrentPoll()) return;
    updateChatView(snapshot);
    // A terminal phase stops polling, but the messages that came before it still load.
    polledGeneration = pollGeneration;
    if (['merge-queued', 'merging'].includes(snapshot.historyRestoreState)) {
      rememberRestoreJob(polledOperationId);
    } else if (snapshot.historyRestoreState === 'completed' || snapshot.historyRestoreState === 'failed') {
      forgetRestoreJob(polledIdentityId, polledOperationId);
    }
    if (snapshot.messageCount > messageCursor) {
      messagesFailed = true;
      await loadLatestMessages(snapshot.messageCount, isCurrentPoll);
      messagesFailed = false;
    }
  } catch (_) {
    if (isCurrentPoll() && !missingRestoreJob) chatStatus.textContent = '로컬 프로그램에서 연결 상태를 읽지 못했습니다.';
  }
  if (isCurrentPoll() && operationId && (messagesFailed
    || !['failed', 'disconnected', 'closed'].includes(lastPhase)
    || ['merge-queued', 'merging'].includes(latestChatSnapshot?.historyRestoreState))) {
    const timerGeneration = polledGeneration;
    pollTimer = setTimeout(() => {
      if (pollGeneration === timerGeneration) pollChat();
    }, 350);
  }
}

async function attachChat(id) {
  if (operationId && operationId !== id) {
    const previousDraftKey = chatDraftKey();
    if (previousDraftKey) chatDrafts.delete(previousDraftKey);
  }
  stopPolling();
  chatViewGeneration += 1;
  pendingConfirmationFocus = null;
  sendingMessage = false;
  sendStatus.textContent = '';
  sendStatus.hidden = true;
  const deliveryStatus = document.querySelector('#delivery-status');
  deliveryStatus.textContent = '';
  deliveryStatus.hidden = true;
  storageStatus.textContent = '';
  storageStatus.hidden = true;
  operationId = id;
  const draftKey = chatDraftKey();
  chatText.value = draftKey ? (chatDrafts.get(draftKey) || '') : '';
  resizeChatInput();
  canReturnToChat = true;
  latestChatSnapshot = null;
  syncChatReturnButton();
  sessionStorage.setItem(operationKey, operationId);
  clearConversationMessages();
  dismissedTransitionKey = '';
  lastPhase = '';
  chatView.dataset.phase = 'connecting';
  chatView.dataset.chatBody = 'none';
  chatView.dataset.workflowVisible = 'false';
  chatStatus.textContent = 'relay에 연결하고 상대를 찾는 중입니다.';
  verification.hidden = true;
  document.querySelector('#identity-transition-panel').hidden = true;
  document.querySelector('#history-restore-panel').hidden = true;
  document.querySelector('#history-restore-request').hidden = true;
  conversation.hidden = true;
  sendForm.hidden = true;
  document.querySelector('#chat-title').textContent = '대화 연결';
  updateSendButton();
  document.querySelector('#confirm-peer').disabled = false;
  show('chat');
  await pollChat();
}

async function startChat(path, code) {
  message.textContent = '';
  try {
    const response = await request(path, code);
    if (!response.ok) {
      message.textContent = response.status === 412
        ? '로그인이 필요합니다.'
        : response.status === 409
          ? '연결 모드 설정을 적용하려면 터미널에서 프로그램을 종료한 뒤 다시 실행하세요.'
          : '초대 코드를 확인하거나 relay 연결을 다시 시도하세요.';
      return;
    }
    await attachChat(await response.text());
  } catch (_) {
    message.textContent = '연결을 시작하지 못했습니다.';
  }
}

async function restoreSession() {
  if (!token) { show('bridge'); return; }
  try {
    if ((await request('/api/session')).ok && await refreshIdentity()) {
      const savedOperation = sessionStorage.getItem(operationKey);
      if (savedOperation) {
        const status = await request('/api/chat/status', savedOperation);
        if (status.ok) { await attachChat(savedOperation); return; }
        sessionStorage.removeItem(operationKey);
      }
      return;
    }
    token = null;
    identitySessionGeneration += 1;
    clearBackupImportState();
    sessionStorage.removeItem(sessionKey);
    sessionStorage.removeItem(operationKey);
    show('bridge');
  } catch (_) {
    show('bridge');
    message.textContent = '로컬 프로그램에 연결할 수 없습니다.';
  }
}

bridgeForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  message.textContent = '';
  try {
    const response = await request('/api/connect', bridgeCode.value.trim(), null);
    bridgeCode.value = '';
    if (!response.ok) { message.textContent = '연결할 수 없습니다. 터미널에서 새 코드를 발급받으세요.'; return; }
    token = await response.text();
    identitySessionGeneration += 1;
    clearBackupImportState();
    sessionStorage.setItem(sessionKey, token);
    await refreshIdentity();
  } catch (_) { message.textContent = '로컬 프로그램에 연결할 수 없습니다.'; }
});

document.querySelector('#create').addEventListener('click', async () => {
  message.textContent = '';
  try {
    const response = await request('/api/identity/create');
    if (!response.ok) { message.textContent = '코드를 생성할 수 없습니다.'; return; }
    generatedCode.value = await response.text();
    createdNote.textContent = '';
    show('created');
  } catch (_) { message.textContent = '코드를 생성할 수 없습니다.'; }
});

document.querySelector('#copy-code').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(generatedCode.value); message.textContent = '코드를 복사했습니다.'; }
  catch (_) { message.textContent = '복사하지 못했습니다. 코드를 직접 선택해 복사하세요.'; }
});

document.querySelector('#save-code').addEventListener('click', () => {
  const url = URL.createObjectURL(new Blob([generatedCode.value + '\n'], { type: 'text/plain;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'another-dimension-code.txt';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  message.textContent = '코드 파일 저장을 시작했습니다.';
});

document.querySelector('#continue').addEventListener('click', async () => {
  generatedCode.value = '';
  createdNote.textContent = '';
  message.textContent = '';
  try { await refreshIdentity(); } catch (_) { message.textContent = '신원을 확인할 수 없습니다.'; }
});

const replaceIdentityDialog = document.querySelector('#replace-identity-dialog');
document.querySelector('#replace-identity').addEventListener('click', () => {
  replaceIdentityDialog.showModal();
});
document.querySelector('#cancel-identity-replacement').addEventListener('click', () => {
  replaceIdentityDialog.close();
});
document.querySelector('#confirm-identity-replacement').addEventListener('click', async () => {
  replaceIdentityDialog.close();
  message.textContent = '';
  try {
    const response = await request('/api/identity/replace');
    if (!response.ok) {
      message.textContent = response.status === 409
        ? '진행 중인 대화를 종료한 뒤 다시 시도하세요.'
        : '기록을 새 신원으로 복사하지 못했습니다. 기존 신원은 유지됩니다.';
      return;
    }
    generatedCode.value = await response.text();
    createdNote.textContent = '신원을 교체했습니다. 새 코드를 저장하고 상대와 새 초대에서 전체 지문을 별도 경로로 확인하세요. 상대는 기존 확인 기록이 일치하면 직접 선택해 대화를 연결할 수 있습니다. 이전 코드는 무효화되지 않았습니다.';
    show('created');
  } catch (_) {
    message.textContent = '신원을 교체하지 못했습니다. 기존 신원은 유지됩니다.';
  }
});

document.querySelector('#add-code').addEventListener('click', async () => {
  message.textContent = '';
  try {
    const response = await request('/api/identity/add-code');
    if (!response.ok) { message.textContent = '새 코드를 발급하지 못했습니다.'; return; }
    addedCode.value = await response.text();
    if (!managementDialog.open || managementPanes.identity.hidden) {
      clearAddedCodeDisplay();
      return;
    }
    addedCodeSaved = false;
    addedCodeView.hidden = false;
  } catch (_) { message.textContent = '새 코드를 발급하지 못했습니다.'; }
});

document.querySelector('#copy-added-code').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(document.querySelector('#added-code').value);
    message.textContent = '코드를 복사했습니다.';
  } catch (_) { message.textContent = '복사하지 못했습니다. 코드를 직접 선택해 복사하세요.'; }
});

document.querySelector('#save-added-code').addEventListener('click', () => {
  const value = addedCode.value;
  if (!value) return;
  const url = URL.createObjectURL(new Blob([value + '\n'], { type: 'text/plain;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'another-dimension-code.txt';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  addedCodeSaved = true;
  message.textContent = '코드 파일 저장을 시작했습니다.';
});

document.querySelector('#close-added-code').addEventListener('click', () => {
  if (confirmAddedCodeDismissal()) clearAddedCodeDisplay();
});

document.querySelector('#network-mode-choice').addEventListener('change', (event) => {
  document.querySelector('#tor-settings').hidden = event.target.value !== 'tor';
});

document.querySelector('#save-settings').addEventListener('click', async () => {
  const mode = document.querySelector('#network-mode-choice').value;
  const socks = document.querySelector('#tor-socks-address').value.trim();
  const notifications = document.querySelector('#notifications-enabled').checked;
  const relayUrls = document.querySelector('#relay-list').value.split('\n');
  const status = document.querySelector('#settings-status');
  try {
    const response = await request('/api/settings/save', JSON.stringify({ mode, socks, notifications, relayUrls }));
    if (response.status === 409) {
      status.textContent = '연결 중인 대화를 먼저 종료하세요.';
      return;
    }
    if (!response.ok) {
      const detail = await response.text();
      status.textContent = detail || '설정을 저장하지 못했습니다. 주소와 입력값을 확인하세요.';
      return;
    }
    const saved = await response.json();
    activeNetworkMode = saved.activeMode === 'tor' ? 'tor' : 'general';
    status.textContent = saved.restartRequired
      ? '설정을 저장했습니다. 연결 설정 적용을 위해 터미널에서 프로그램을 종료한 뒤 다시 실행하세요. 터미널의 새 주소와 로컬 연결 코드를 사용하고, 다시 연 화면에서 개인 접속 코드로 로그인하세요.'
      : '설정을 저장했습니다.';
    document.querySelector('#network-mode').textContent = saved.activeMode === 'tor'
      ? `현재 연결: Tor SOCKS (${saved.activeSocks}) · SOCKS 서비스가 Tor인지 앱에서 확인하지 않으며, 외부 브라우저의 네트워크 경로도 제어하지 않습니다.`
      : '현재 연결: 일반 연결 · relay에 실제 IP가 보일 수 있습니다.';
    const activeRelays = Array.isArray(saved.activeRelays)
      ? saved.activeRelays
      : (saved.activeRelay ? [saved.activeRelay] : []);
    document.querySelector('#active-relay').textContent = `현재 실행 설정 relay 목록: ${activeRelays.join(', ') || '없음'} · 연결 가능한 목록의 relay 경로를 사용합니다.`;
  } catch (_) {
    status.textContent = '설정을 저장하지 못했습니다.';
  }
});

loginForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  message.textContent = '';
  try {
    const response = await request('/api/identity/login', identityCode.value.trim());
    identityCode.value = '';
    if (!response.ok) { message.textContent = '코드 형식을 확인하세요. 이미 로그인되어 있다면 새로고침하세요.'; return; }
    await refreshIdentity();
  } catch (_) { identityCode.value = ''; message.textContent = '로그인할 수 없습니다.'; }
});

document.querySelector('#logout').addEventListener('click', async () => {
  identitySessionGeneration += 1;
  clearBackupImportState();
  chatViewGeneration += 1;
  pendingConfirmationFocus = null;
  sendingMessage = false;
  clearChatDrafts();
  sendStatus.textContent = '';
  sendStatus.hidden = true;
  try {
    if (latestChatSnapshot && ['merge-queued', 'merging'].includes(latestChatSnapshot.historyRestoreState) && operationId) {
      rememberRestoreJob(operationId);
    }
    stopPolling();
    if (!(await request('/api/identity/logout')).ok) throw new Error('logout failed');
    operationId = null;
    canReturnToChat = false;
    lastPhase = '';
    chatText.value = '';
    resizeChatInput();
    updateSendButton();
    sessionStorage.removeItem(operationKey);
    latestChatSnapshot = null;
    identityId.textContent = '';
    setHistoryDeletionBusy(false);
    selectedHistoryPeer = '';
    selectedHistoryMessages = [];
    historySummaries = [];
    dismissedTransitionKey = '';
    clearReprotectState();
    clearConversationMessages();
    historyMessages.replaceChildren();
    historyList.replaceChildren();
    // The server ends every session at logout and prints a new connection code.
    token = null;
    sessionStorage.removeItem(sessionKey);
    show('bridge');
    message.textContent = '로그아웃했습니다. 다시 사용하려면 터미널에 새로 표시된 연결 코드를 입력하세요.';
  } catch (_) {
    message.textContent = '로그아웃하지 못했습니다. 로컬 프로그램을 종료하세요.';
    if (operationId) pollChat();
  }
});

document.querySelectorAll('.disconnect').forEach((button) => button.addEventListener('click', async () => {
  identitySessionGeneration += 1;
  clearBackupImportState();
  chatViewGeneration += 1;
  pendingConfirmationFocus = null;
  try {
    const response = await request('/api/disconnect');
    if (!response.ok && response.status !== 401) throw new Error('disconnect failed');
  } catch (_) { message.textContent = '연결을 해제하지 못했습니다. 로컬 프로그램을 종료하세요.'; return; }
  leaveSession('터미널에서 새 코드를 발급받으세요.');
}));

document.querySelector('#create-invite').addEventListener('click', async () => {
  if (inviteCreationPending) return;
  const requestGeneration = ++inviteFlowGeneration;
  const requestIdentityId = identityId.textContent.trim();
  const requestToken = token;
  const requestSessionGeneration = identitySessionGeneration;
  const isCurrentRequest = () => inviteFlowGeneration === requestGeneration
    && identityId.textContent.trim() === requestIdentityId
    && token === requestToken
    && identitySessionGeneration === requestSessionGeneration;
  inviteCreationPending = true;
  currentInvite = '';
  inviteCode.value = '';
  document.querySelector('#create-invite').disabled = true;
  message.textContent = '';
  try {
    const response = await request('/api/invite/create', '', requestToken);
    if (!isCurrentRequest()) return;
    if (response.status === 409) { message.textContent = '연결 모드 설정을 적용하려면 프로그램을 다시 실행하세요.'; return; }
    if (response.status === 412) { message.textContent = '초대 코드를 만들려면 먼저 로그인하세요.'; return; }
    if (!response.ok) throw new Error('invite generation failed');
    const generatedInvite = await response.text();
    if (!isCurrentRequest()) return;
    if (!generatedInvite.trim()) throw new Error('empty invite response');
    currentInvite = generatedInvite;
    inviteCode.value = currentInvite;
    message.textContent = '';
    show('invite');
  } catch (_) {
    if (isCurrentRequest()) message.textContent = '초대 코드를 생성할 수 없습니다. 다시 생성해 주세요.';
  } finally {
    if (inviteFlowGeneration === requestGeneration) {
      inviteCreationPending = false;
      document.querySelector('#create-invite').disabled = false;
    }
  }
});

document.querySelector('#copy-invite').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(currentInvite); message.textContent = '초대 코드를 복사했습니다.'; }
  catch (_) { message.textContent = '복사하지 못했습니다. 코드를 직접 선택해 복사하세요.'; }
});

document.querySelector('#save-invite').addEventListener('click', () => {
  const url = URL.createObjectURL(new Blob([currentInvite + '\n'], { type: 'text/plain;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'another-dimension-invite.txt';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  message.textContent = '초대 코드 파일 저장을 시작했습니다.';
});

document.querySelector('#start-room').addEventListener('click', async () => {
  if (roomCreationPending) return;
  const code = currentInvite;
  if (!code) {
    message.textContent = '사용할 초대 코드가 없습니다. 새 초대 코드를 생성하세요.';
    return;
  }
  const requestGeneration = ++inviteFlowGeneration;
  const requestIdentityId = identityId.textContent.trim();
  const requestToken = token;
  const requestSessionGeneration = identitySessionGeneration;
  const isCurrentRequest = () => inviteFlowGeneration === requestGeneration
    && identityId.textContent.trim() === requestIdentityId
    && token === requestToken
    && identitySessionGeneration === requestSessionGeneration
    && currentInvite === code
    && !inviteView.hidden;
  const unknownResult = () => {
    message.textContent = '방 생성 결과를 확인하지 못했습니다. 서버에서 연결 작업을 시작했을 수 있고, 이 화면에서는 그 작업의 진행 여부를 조회할 수 없습니다. 초대 코드는 보존했습니다. 이 연결 시도를 정리하려면 프로그램을 종료한 뒤 다시 실행하세요. 이후 새 초대 코드를 생성해 상대에게 전달할 수 있습니다. 이미 relay에 전달된 내용이 있는지는 확인할 수 없습니다.';
  };
  roomCreationPending = true;
  const startRoomButton = document.querySelector('#start-room');
  startRoomButton.disabled = true;
  message.textContent = '방 생성 요청 중입니다.';
  try {
    const response = await request('/api/chat/create', code, requestToken);
    if (!response.ok) {
      if (!isCurrentRequest()) return;
      if (response.status === 400) {
        message.textContent = '서버가 초대 코드를 유효하지 않은 형식으로 거부했습니다. 코드는 화면에 보존했습니다. 새 초대 코드를 생성해 다시 시작하세요.';
      } else if (response.status === 412) {
        message.textContent = '로그인이 필요해 방 생성을 거부했습니다. 초대 코드는 화면에 보존했습니다. 로그인 상태를 확인한 뒤 진행하세요.';
      } else if (response.status === 409) {
        message.textContent = '연결 설정이 적용되지 않아 방 생성을 거부했습니다. 이 응답에서는 연결 작업이 생성되지 않았습니다. 현재 초대 코드는 재시작 후 복원되지 않습니다. 프로그램을 다시 실행한 뒤 새 초대 코드를 생성해 상대에게 다시 전달하세요.';
      } else {
        message.textContent = `서버가 HTTP ${response.status} 응답을 반환했습니다. 초대 코드는 보존했습니다. 연결 작업 생성 여부와 같은 코드 재시도의 안전성은 이 응답만으로 확인할 수 없습니다.`;
      }
      return;
    }
    const createdOperationId = (await response.text()).trim();
    if (!isCurrentRequest()) {
      if (createdOperationId) {
        const stillOwnsSession = identityId.textContent.trim() === requestIdentityId
          && token === requestToken
          && identitySessionGeneration === requestSessionGeneration;
        if (stillOwnsSession) request('/api/chat/cancel', createdOperationId, requestToken).catch(() => {});
      }
      return;
    }
    if (!createdOperationId) {
      unknownResult();
      return;
    }
    currentInvite = '';
    inviteCode.value = '';
    message.textContent = '';
    roomCreationPending = false;
    startRoomButton.disabled = false;
    await attachChat(createdOperationId.trim());
  } catch (_) {
    if (isCurrentRequest()) unknownResult();
  } finally {
    if (inviteFlowGeneration === requestGeneration) {
      roomCreationPending = false;
      startRoomButton.disabled = false;
    }
  }
});

document.querySelector('#discard-invite').addEventListener('click', () => {
  invalidateInviteFlow();
  inviteCode.value = '';
  currentInvite = '';
  show('active');
});

joinForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const code = joinCode.value.trim();
  joinCode.value = '';
  if (code.startsWith('ADI1-') || code.startsWith('ADI2-')) {
    message.textContent = '이 초대 코드는 이전 연결 프로토콜용입니다. 두 기기에서 같은 앱 버전을 사용해 새 코드를 만드세요.';
    return;
  }
  await startChat('/api/chat/join', code);
});

document.querySelector('#confirm-peer').addEventListener('click', async () => {
  if (!operationId) return;
  const confirmPeer = document.querySelector('#confirm-peer');
  const confirmingOperationId = operationId;
  const confirmingIdentityId = identityId.textContent.trim();
  const confirmingToken = token;
  const confirmingSessionGeneration = identitySessionGeneration;
  const confirmingViewGeneration = chatViewGeneration;
  const isCurrentConfirmation = () => operationId === confirmingOperationId
    && identityId.textContent.trim() === confirmingIdentityId
    && token === confirmingToken
    && identitySessionGeneration === confirmingSessionGeneration
    && chatViewGeneration === confirmingViewGeneration;
  pendingConfirmationFocus = {
    operationId: confirmingOperationId,
    viewGeneration: confirmingViewGeneration,
  };
  confirmPeer.disabled = true;
  try {
    const response = await request('/api/chat/confirm', confirmingOperationId, confirmingToken);
    if (!isCurrentConfirmation()) return;
    if (!response.ok) throw new Error('confirmation failed');
    if (['verification', 'confirming'].includes(lastPhase)) {
      if (!chatView.hidden && lastPhase === 'verification') {
        setTextIfChanged(chatStatus, '상대 확인 응답을 기다리는 중입니다.');
      }
      confirmPeer.disabled = true;
    }
  } catch (_) {
    if (!isCurrentConfirmation()) return;
    if (lastPhase === 'verification') {
      confirmPeer.disabled = false;
      pendingConfirmationFocus = null;
      if (!chatView.hidden) setTextIfChanged(chatStatus, '확인 요청을 보내지 못했습니다.');
    }
  }
});

document.querySelector('#identity-transition-dismiss').addEventListener('click', () => {
  dismissedTransitionKey = document.querySelector('#identity-transition-dismiss').dataset.transitionKey || '';
  document.querySelector('#identity-transition-panel').hidden = true;
});

document.querySelector('#identity-transition-accept').addEventListener('click', async () => {
  const previousPeerId = document.querySelector('#identity-transition-choice').value;
  const button = document.querySelector('#identity-transition-accept');
  if (!operationId || !previousPeerId) return;
  button.disabled = true;
  try {
    const response = await request('/api/chat/link-identity', `${operationId}\n${previousPeerId}`);
    if (!response.ok) throw new Error((await response.text()) || 'link failed');
    document.querySelector('#identity-transition-panel').hidden = true;
    message.textContent = '기존 기록을 현재 대화에 연결했습니다. 상대가 변경 알림을 받았는지는 확인되지 않습니다.';
    await refreshHistoryList();
  } catch (error) {
    message.textContent = error instanceof Error && error.message && error.message !== 'link failed'
      ? error.message
      : '기록을 연결하지 못했습니다. 기존 기록은 유지되어 있습니다.';
  } finally {
    button.disabled = false;
  }
});

document.querySelector('#history-restore-request').addEventListener('click', async () => {
  if (!operationId) return;
  try {
    const response = await request('/api/chat/request-history-restore', operationId);
    if (!response.ok) throw new Error((await response.text()) || 'request failed');
  } catch (error) {
    message.textContent = error instanceof Error && error.message !== 'request failed'
      ? error.message
      : '상대 기록을 요청하지 못했습니다.';
  }
});

async function resolveHistoryRestore(accept) {
  if (!operationId) return;
  const restoreState = latestChatSnapshot?.historyRestoreState || 'idle';
  const acceptingTransfer = accept && restoreState === 'awaiting-transfer-consent';
  const cancellingTransfer = !accept
    && document.querySelector('#history-restore-decline').textContent === '전송 취소';
  if (accept && restoreState === 'awaiting-merge-consent') {
    rememberRestoreJob(operationId);
  }
  try {
    const response = await request('/api/chat/resolve-history-restore', JSON.stringify({ operationId, accept }));
    if (!response.ok) throw new Error((await response.text()) || 'restore failed');
    if (accept && restoreState === 'awaiting-merge-consent') {
      rememberRestoreJob(operationId);
    }
    message.textContent = accept
      ? acceptingTransfer ? '전송 요청을 접수했습니다. 완료 후 미리 보기에서 최종 병합을 확인하세요.' : '최종 병합 요청을 접수했습니다. 상태 조회에서 완료 또는 실패를 확인하세요.'
      : cancellingTransfer
        ? '기록 전송을 취소했습니다. 로컬 기록은 변경되지 않았습니다.'
        : '복원을 거부했습니다. 로컬 기록은 변경되지 않았습니다.';
  } catch (error) {
    message.textContent = error instanceof Error && error.message !== 'restore failed'
      ? error.message
      : '기록 복원을 처리하지 못했습니다. 로컬 기록은 변경되지 않았습니다.';
  }
}

document.querySelector('#history-restore-accept').addEventListener('click', () => resolveHistoryRestore(true));
document.querySelector('#history-restore-decline').addEventListener('click', () => resolveHistoryRestore(false));

sendForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!operationId || sendingMessage || !chatText.value.trim()) return;
  const sentOperationId = operationId;
  const sentIdentityId = identityId.textContent.trim();
  const sentSessionGeneration = identitySessionGeneration;
  const sentViewGeneration = chatViewGeneration;
  const text = chatText.value;
  const sentFocusTarget = document.activeElement;
  const body = `${sentOperationId}\n${text}`;
  const isCurrentSend = () => operationId === sentOperationId
    && identityId.textContent.trim() === sentIdentityId
    && identitySessionGeneration === sentSessionGeneration
    && chatViewGeneration === sentViewGeneration;
  sendingMessage = true;
  sendStatus.textContent = '';
  sendStatus.hidden = true;
  updateSendButton();
  try {
    const response = await request('/api/chat/send', body);
    if (!isCurrentSend()) return;
    if (!response.ok) {
      const detail = await response.text();
      if (!isCurrentSend()) return;
      if (response.status === 409) {
        sendStatus.textContent = detail || '현재 대화 상태에서는 전송할 수 없습니다. 연결 상태를 확인한 뒤 다시 시도하세요.';
        sendStatus.hidden = false;
        return;
      }
      throw new Error('send failed');
    }
    if (!isCurrentSend()) return;
    if (messagesDetached) showLatestMessages();
    if (chatText.value === text) {
      chatText.value = '';
      resizeChatInput();
      const draftKey = chatDraftKey(sentIdentityId, sentOperationId, sentSessionGeneration);
      if (draftKey) chatDrafts.set(draftKey, '');
    }
    const focusIsStillInSendForm = Boolean(sentFocusTarget)
      && (sentFocusTarget === chatText || sendForm.contains(sentFocusTarget));
    if (isCurrentSend() && !chatView.hidden && sentFocusTarget
      && document.activeElement === sentFocusTarget && focusIsStillInSendForm) chatText.focus();
  } catch (_) {
    if (isCurrentSend()) {
      sendStatus.textContent = '전송 결과를 확인하지 못했습니다. 입력을 보존했습니다. 다시 보내면 중복될 수 있습니다.';
      sendStatus.hidden = false;
    }
  } finally {
    if (isCurrentSend()) {
      sendingMessage = false;
      updateSendButton();
    }
  }
});

chatText.addEventListener('input', () => {
  const draftKey = chatDraftKey();
  if (draftKey) chatDrafts.set(draftKey, chatText.value);
  resizeChatInput();
  updateSendButton();
});

chatText.addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return;
  event.preventDefault();
  if (lastPhase === 'connected' && !sendingMessage && chatText.value.trim()) sendForm.requestSubmit();
});

document.querySelector('#close-chat').addEventListener('click', async () => {
  if (latestChatSnapshot && ['merge-queued', 'merging'].includes(latestChatSnapshot.historyRestoreState) && operationId) {
    rememberRestoreJob(operationId);
  }
  const closingOperationId = operationId;
  const closingIdentityId = identityId.textContent.trim();
  const closingSessionGeneration = identitySessionGeneration;
  const closingDraftKey = chatDraftKey();
  if (closingDraftKey) chatDrafts.delete(closingDraftKey);
  chatText.value = '';
  resizeChatInput();
  sendStatus.textContent = '';
  sendStatus.hidden = true;
  chatViewGeneration += 1;
  pendingConfirmationFocus = null;
  sendingMessage = false;
  operationId = null;
  canReturnToChat = false;
  syncChatReturnButton();
  updateSendButton();
  sessionStorage.removeItem(operationKey);
  stopPolling();
  latestChatSnapshot = null;
  clearConversationMessages();
  show('active');
  const closingViewGeneration = chatViewGeneration;
  if (closingOperationId) await request('/api/chat/cancel', closingOperationId).catch(() => {});
  if (chatViewGeneration !== closingViewGeneration || operationId !== null
    || identityId.textContent.trim() !== closingIdentityId
    || identitySessionGeneration !== closingSessionGeneration) return;
  refreshHistoryList().catch(() => {});
});

historyFilter.addEventListener('input', filterHistoryList);
messageFilter.addEventListener('input', renderHistoryMessages);
document.querySelector('#history-page-next').addEventListener('click', async () => {
  if (!historyNextCursor) return;
  historyCursorStack.push(historyNextCursor);
  if (!(await loadHistoryPage(historyNextCursor))) historyCursorStack.pop();
});
document.querySelector('#history-page-prev').addEventListener('click', async () => {
  if (historyCursorStack.length <= 1) return;
  historyCursorStack.pop();
  await loadHistoryPage(historyCursorStack[historyCursorStack.length - 1]);
});
document.querySelector('#history-page-reload').addEventListener('click', () => {
  if (selectedHistoryPeer) openHistory(selectedHistoryPeer).catch(() => {});
});
document.querySelector('#history-back').addEventListener('click', () => show('active'));
document.querySelector('#contact-reconnect').addEventListener('click', () => startChat('/api/chat/reconnect', selectedHistoryPeer));
document.querySelector('#contact-export').addEventListener('click', async () => {
  try {
    const response = await request('/api/contacts/export-backup', selectedHistoryPeer);
    if (!response.ok) throw new Error('backup unavailable');
    const binary = atob(await response.text());
    const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'another-dimension-contact.adcontact';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    message.textContent = '상대방 신원 정보 백업을 저장했습니다.';
  } catch (_) { message.textContent = '상대방 신원 정보를 백업하지 못했습니다.'; }
});
document.querySelector('#contact-import').addEventListener('click', async () => {
  const task = beginManagementTask();
  const isCurrent = () => isCurrentManagementTask(task);
  clearManagementHistoryStatus();
  const input = document.querySelector('#contact-file');
  const file = input.files[0];
  if (!file || file.size > 256) { reportManagementTaskResult(task, '상대방 신원 정보 백업 파일을 선택하세요.'); return; }
  let importRequestStarted = false;
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (!isCurrent()) return;
    importRequestStarted = true;
    const response = await request('/api/contacts/import-backup', btoa(String.fromCharCode(...bytes)));
    if (response.status === 409) { reportManagementTaskResult(task, '연결을 종료하세요. 기존 상대 신원 정보와 충돌하는 백업은 가져올 수 없습니다.'); return; }
    if (!response.ok) throw new Error('invalid backup');
    if (isCurrent()) input.value = '';
    reportManagementTaskResult(task, '상대방 신원 정보를 복원했습니다. 오래된 백업의 최신 여부는 확인할 수 없습니다.', true);
    if (isCurrent()) {
      try { await refreshHistoryList(isCurrent); } catch (_) { /* keep the confirmed import result visible */ }
    }
  } catch (_) {
    if (isCurrent() || importRequestStarted) {
      reportManagementTaskResult(task, '백업을 읽지 못했거나 개인 접속 코드가 다릅니다.');
    }
  }
});
document.querySelector('#history-export').addEventListener('click', () => {
  const lines = selectedHistoryMessages.map((item) => `${formatTime(item.time)} [${item.sender}]: ${item.text}`);
  const url = URL.createObjectURL(new Blob([lines.join('\n') + (lines.length ? '\n' : '')], { type: 'text/plain;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = `another-dimension-${selectedHistoryPeer.slice(0, 12)}.txt`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

document.querySelector('#history-backup-export').addEventListener('click', async () => {
  const passwordField = document.querySelector('#history-backup-export-password');
  const confirmationField = document.querySelector('#history-backup-export-password-confirm');
  const password = passwordField.value;
  if (password !== confirmationField.value) {
    passwordField.value = '';
    confirmationField.value = '';
    message.textContent = '백업 비밀번호가 일치하지 않습니다.';
    return;
  }
  if (password && [...password].length < 12) {
    passwordField.value = '';
    confirmationField.value = '';
    message.textContent = '백업 비밀번호는 12자 이상이어야 합니다.';
    return;
  }
  try {
    await saveBackupTransfer('export', { peerId: selectedHistoryPeer, password }, 'another-dimension-backup.adbak');
    message.textContent = '암호화 백업 파일을 저장했습니다.';
  } catch (_) {
    message.textContent = '백업을 저장하지 못했습니다. 저장 위치, 연결 상태와 입력값을 확인하세요.';
  } finally {
    passwordField.value = '';
    confirmationField.value = '';
  }
});

document.querySelector('#history-bundle-export').addEventListener('click', async () => {
  const task = beginManagementTask();
  clearManagementHistoryStatus();
  const peerIds = [...historyList.querySelectorAll('input[data-bundle-peer-id]:checked')]
    .map(input => input.dataset.bundlePeerId);
  if (!peerIds.length) { reportManagementTaskResult(task, '백업할 대화를 선택하세요.'); return; }
  if (peerIds.length > 128) { reportManagementTaskResult(task, '대화 묶음 백업은 한 번에 최대 128개 대화까지 선택할 수 있습니다.'); return; }
  if (!window.confirm(`선택한 ${peerIds.length}개 대화를 암호화 백업으로 저장할까요?`)) return;
  let requestStarted = false;
  try {
    await saveBackupTransfer('bundle-export', { peerIds }, 'another-dimension-conversations.adbak',
      () => isCurrentManagementTask(task), () => { requestStarted = true; });
    reportManagementTaskResult(task, `${peerIds.length}개 대화의 암호화 백업을 저장했습니다.`);
  } catch (_) {
    if (isCurrentManagementTask(task) || requestStarted) {
      reportManagementTaskResult(task, '대화 백업을 만들거나 저장하지 못했습니다. 저장 위치와 연결 상태를 확인하세요.');
    }
  }
});

document.querySelector('#history-backup-import').addEventListener('click', async () => {
  const workGeneration = backupImportWork.begin();
  const importIdentityId = identityId.textContent.trim();
  const importSession = token;
  const importSessionGeneration = identitySessionGeneration;
  const isCurrentImport = () => backupImportWork.isCurrent(workGeneration)
    && identitySessionGeneration === importSessionGeneration
    && identityId.textContent.trim() === importIdentityId
    && token === importSession;
  const importStatus = document.querySelector('#history-backup-import-result');
  let completedImportResult = null;
  const setImportResult = (result, detail = '') => {
    importStatus.dataset.result = result;
    const title = result === 'success' ? '백업 가져오기 성공'
      : result === 'cleanup-warning' ? '가져오기 완료 · 임시 파일 정리 실패'
        : result === 'unknown' ? '가져오기 결과 확인 필요'
        : '백업 가져오기 실패';
    importStatus.textContent = detail ? `${title}. ${detail}` : title;
    importStatus.hidden = false;
  };
  importStatus.hidden = true;
  importStatus.textContent = '';
  delete importStatus.dataset.result;
  const file = document.querySelector('#history-backup-file').files[0];
  const passwordField = document.querySelector('#history-backup-import-password');
  const password = passwordField.value;
  if (!file) {
    passwordField.value = '';
    const detail = '가져올 백업 파일을 선택하세요.';
    setImportResult('failure', detail);
    message.textContent = detail;
    return;
  }
  if (password && [...password].length < 12) {
    passwordField.value = '';
    const detail = '백업 비밀번호는 12자 이상이어야 합니다.';
    setImportResult('failure', detail);
    message.textContent = detail;
    return;
  }
  let transferId = null;
  let imported = false;
  let importRequestStarted = false;
  try {
    const header = new Uint8Array(await file.slice(0, 8).arrayBuffer());
    if (!isCurrentImport()) return;
    const backupMagic = new TextDecoder().decode(header);
    const hasLinkedIdentityData = backupMagic === 'ADBACK5\0' || backupMagic === 'ADBACK7\0'
      || backupMagic === 'ADBACK6\0' || backupMagic === 'ADPACK1\0'
      || backupMagic === 'ADPACK2\0' || backupMagic === 'ADPACK3\0';
    const legacyFormat = legacyBackupFormats[backupMagic] || null;
    if (legacyFormat
      && !window.confirm(`${legacyFormat.kind}은 이전 형식입니다. ${legacyFormat.risk} 새 형식보다 변조 탐지 범위가 제한됩니다. 가져온 메시지에는 '서명 없음 · 미검증' 표시가 붙습니다. 이 한계를 이해하고 가져오시겠습니까?`)) return;
    if (hasLinkedIdentityData
      && !window.confirm('이 백업에는 이전 신원 연결 정보가 포함될 수 있습니다. 파일 인증에 성공한 경우에만 해당 관계를 이 기기에 복원합니다. 계속할까요?')) return;
    transferId = await uploadBackupFile(file, isCurrentImport, importSession);
    if (!isCurrentImport()) return;
    importRequestStarted = true;
    const response = await request('/api/history/backup-transfer', JSON.stringify({ action: 'import', transferId, password, ...(legacyFormat ? { allowLegacy: true } : {}) }), importSession);
    transferId = null;
    if (!isCurrentImport()) return;
    if (response.status === 409) {
      const detail = '먼저 모든 대화 연결을 종료한 뒤 다시 시도하세요.';
      setImportResult('failure', detail);
      message.textContent = detail;
      return;
    }
    if (!response.ok) {
      const detail = (await response.text()) || '백업을 검증하거나 저장하지 못했습니다.';
      if (!isCurrentImport()) return;
      const partial = detail.match(/backup bundle failed after applying (\d+) conversation\(s\):/i);
      const cleanupWarning = detail.startsWith('backup import completed but temporary upload cleanup failed');
      if (partial && Number(partial[1]) > 0) {
        const guidance = `${detail} 적용된 대화 ID는 오류 응답에 없어 특정할 수 없습니다. 기록 목록을 새로고침해 적용된 대화를 확인하고, 원본 백업 파일은 보관하세요. 미적용 대화만 선택해 재시도하는 기능은 없습니다.`;
        setImportResult('failure', guidance);
        message.textContent = guidance;
        try { await refreshHistoryList(isCurrentImport); } catch (_) { /* preserve the server's partial-application result */ }
      } else if (cleanupWarning) {
        const guidance = `${detail} 적용된 대화 ID는 응답에 없어 특정할 수 없습니다. 기록 목록에서 가져온 대화를 확인하세요. 임시 업로드 파일은 자동 정리되지 않았을 수 있습니다. 앱을 모두 종료한 뒤 README의 수동 정리 안내를 확인하세요.`;
        setImportResult('cleanup-warning', guidance);
        message.textContent = guidance;
        try { await refreshHistoryList(isCurrentImport); } catch (_) { /* import completed; keep the cleanup warning visible */ }
      } else {
        setImportResult('failure', detail);
        message.textContent = detail;
      }
      return;
    }
    const result = await response.json();
    completedImportResult = result;
    if (!isCurrentImport()) return;
    imported = true;
    const listRefreshResult = await refreshHistoryList(isCurrentImport);
    if (!isCurrentImport()) return;
    document.querySelector('#history-backup-file').value = '';
    const listRefreshNotice = listRefreshResult === 'failed'
      ? '기록은 가져왔지만 대화 목록을 갱신하지 못했습니다. 기록 목록을 다시 불러와 확인하세요.'
      : listRefreshResult === 'stale'
        ? '기록은 가져왔지만 목록 갱신 작업이 대체되어 결과를 확인할 수 없습니다. 기록 목록을 다시 불러와 확인하세요.'
        : '';
    if (Array.isArray(result.conversations)) {
      const linked = result.conversations.filter(item => item.linkedIdentityRestored).length;
      message.textContent = `대화 묶음 전체 백업 ${result.conversations.length}개를 기존 기록과 병합했습니다. 특정 대화가 아닌 묶음 전체에 대한 결과입니다.${linked ? ` ${linked}개 대화의 인증된 이전 신원 관계도 복원했습니다.` : ''}${listRefreshNotice ? ` ${listRefreshNotice}` : ''}`;
      setImportResult('success', message.textContent);
    } else {
      const importedPeer = typeof result.peerId === 'string' && result.peerId.length >= 12
        ? `가져온 대상: 대화 ${result.peerId.slice(0, 12)}.`
        : '가져온 대상 ID를 응답에서 확인할 수 없습니다. 기록 목록에서 확인하세요.';
      message.textContent = result.linkedIdentityRestored
        ? `백업을 확인해 기존 기록과 인증된 이전 신원 관계를 복원했습니다. ${importedPeer}${listRefreshNotice ? ` ${listRefreshNotice}` : ''}`
        : `백업을 확인해 기존 기록과 병합했습니다. ${importedPeer}${listRefreshNotice ? ` ${listRefreshNotice}` : ''}`;
      setImportResult('success', message.textContent);
    }
  } catch (_) {
    if (!isCurrentImport()) return;
    if (imported) {
      const importedTarget = completedImportResult && Array.isArray(completedImportResult.conversations)
        ? `대화 묶음 전체 백업 ${completedImportResult.conversations.length}개를 가져왔습니다.`
        : completedImportResult && typeof completedImportResult.peerId === 'string' && completedImportResult.peerId.length >= 12
          ? `가져온 대상: 대화 ${completedImportResult.peerId.slice(0, 12)}.`
          : '가져온 대상 ID를 응답에서 확인할 수 없습니다.';
      const detail = `백업은 가져왔지만 대화 목록을 갱신하지 못했습니다. ${importedTarget} 기록 목록을 다시 불러와 확인하세요.`;
      setImportResult('success', detail);
      message.textContent = detail;
    } else if (importRequestStarted) {
      const detail = '가져오기 요청을 보낸 뒤 결과와 적용 대상 대화를 확인하지 못했습니다. 기록 목록을 새로고침해 적용 여부를 확인하고, 선택한 원본 백업 파일은 보관하세요. 전체 묶음을 다시 가져와도 안전한 재개라고 보장되지 않습니다.';
      setImportResult('unknown', detail);
      message.textContent = detail;
      try { await refreshHistoryList(isCurrentImport); } catch (_) { /* preserve the unknown import result */ }
    } else {
      const detail = '가져오기 요청 전에 백업 파일을 읽거나 업로드하지 못했습니다. 기록 가져오기는 시작되지 않았으며 선택한 원본 백업 파일은 유지됩니다.';
      setImportResult('failure', detail);
      message.textContent = detail;
    }
  } finally {
    if (transferId) {
      await request('/api/history/backup-transfer', JSON.stringify({ action: 'cleanup', transferId }), importSession).catch(() => {});
      const stillCurrentAfterCleanup = isCurrentImport();
      if (stillCurrentAfterCleanup) passwordField.value = '';
    } else if (isCurrentImport()) {
      passwordField.value = '';
    }
  }
});

document.querySelector('#history-reprotect-choose').addEventListener('click', async () => {
  const generation = reprotectWork.begin();
  if (!window.showOpenFilePicker) {
    if (reprotectWork.isCurrent(generation)) {
      message.textContent = '이 브라우저는 안전한 재보호 파일 선택을 지원하지 않습니다. Chromium 기반 브라우저에서 다시 시도하세요.';
    }
    return;
  }
  try {
    const [handle] = await window.showOpenFilePicker({
      multiple: false,
      types: [{ description: '암호화 대화 백업', accept: { 'application/octet-stream': ['.adbak'] } }],
    });
    if (!reprotectWork.isCurrent(generation)) return;
    const file = await handle.getFile();
    if (!reprotectWork.isCurrent(generation)) return;
    reprotectSourceHandle = handle;
    reprotectSourceName = file.name;
    discardReprotectOutput();
    document.querySelector('#history-reprotect-save').disabled = true;
    document.querySelector('#history-reprotect-source').textContent = `${file.name} (${file.size.toLocaleString()} bytes)`;
    message.textContent = '이전 백업 파일을 선택했습니다.';
  } catch (error) {
    if (!reprotectWork.isCurrent(generation)) return;
    if (error.name !== 'AbortError') message.textContent = '백업 파일을 열지 못했습니다.';
  }
});

document.querySelector('#history-reprotect').addEventListener('click', async () => {
  const codeField = document.querySelector('#history-reprotect-previous-code');
  const oldPasswordField = document.querySelector('#history-reprotect-previous-password');
  const newPasswordField = document.querySelector('#history-reprotect-new-password');
  const confirmField = document.querySelector('#history-reprotect-new-password-confirm');
  const { generation, values } = reprotectWork.beginAndClear([
    codeField, oldPasswordField, newPasswordField, confirmField,
  ]);
  const [previousCode, previousPassword, replacementPassword, replacementConfirmation] = values;
  const sourceHandle = reprotectSourceHandle;

  // Invalidate any prior output before validation or asynchronous work.
  discardReprotectOutput();
  document.querySelector('#history-reprotect-save').disabled = true;

  if (!sourceHandle) {
    message.textContent = '먼저 이전 백업 파일을 선택하세요.';
    return;
  }
  if (replacementPassword !== replacementConfirmation) {
    message.textContent = '새 백업 비밀번호가 일치하지 않습니다.';
    return;
  }
  if (replacementPassword && [...replacementPassword].length < 12) {
    message.textContent = '새 백업 비밀번호는 12자 이상이어야 합니다.';
    return;
  }
  try {
    const file = await sourceHandle.getFile();
    if (!reprotectWork.isCurrent(generation)) return;
    const legacyFormat = await legacyBackupFormatOf(file);
    if (!reprotectWork.isCurrent(generation)) return;
    if (legacyFormat
      && !window.confirm(`${legacyFormat.kind}은 이전 형식입니다. ${legacyFormat.risk} 새 백업으로 옮겨도 서명이 없던 메시지는 서명 없이 유지되며 '서명 없음 · 미검증'으로 표시됩니다. 계속 재보호하시겠습니까?`)) {
      message.textContent = '이전 형식 백업의 재보호를 취소했습니다. 원본 파일은 변경하지 않았습니다.';
      return;
    }
    const transferId = await uploadBackupFile(file, () => reprotectWork.isCurrent(generation));
    if (!reprotectWork.isCurrent(generation)) {
      await request('/api/history/backup-transfer', JSON.stringify({ action: 'cleanup', transferId })).catch(() => {});
      return;
    }
    const response = await request('/api/history/backup-transfer', JSON.stringify({
      action: 'reprotect', transferId,
      previousCode,
      previousPassword,
      replacementPassword,
      ...(legacyFormat ? { allowLegacy: true } : {}),
    }));
    if (!response.ok) throw new Error('reprotect failed');
    const output = await response.json();
    if (!reprotectWork.isCurrent(generation)) {
      if (output.transferId) await request('/api/history/backup-transfer', JSON.stringify({ action: 'cleanup', transferId: output.transferId })).catch(() => {});
      return;
    }
    reprotectOutput = output;
    reprotectPassword = replacementPassword;
    document.querySelector('#history-reprotect-save').disabled = false;
    message.textContent = '새 백업을 만들었습니다. 저장 후 파일을 다시 읽어 확인하세요. 원본은 아직 보존되어 있습니다.';
  } catch (_) {
    if (!reprotectWork.isCurrent(generation)) return;
    reprotectOutput = null;
    reprotectPassword = '';
    document.querySelector('#history-reprotect-save').disabled = true;
    message.textContent = '백업, 이전 코드 또는 비밀번호를 확인하지 못했습니다. 원본 파일은 변경하지 않았습니다.';
  }
});

document.querySelector('#history-reprotect-save').addEventListener('click', async () => {
  const sourceHandle = reprotectSourceHandle;
  const output = reprotectOutput;
  const password = reprotectPassword;
  const sourceName = reprotectSourceName;
  if (!output || !sourceHandle) return;
  if (!window.showSaveFilePicker) {
    message.textContent = '이 브라우저는 새 백업을 저장 위치에서 다시 확인하는 기능을 지원하지 않습니다.';
    return;
  }
  const generation = reprotectWork.begin();
  const isCurrent = () => reprotectWork.isCurrent(generation);
  let writable = null;
  let saveStarted = false;
  try {
    const suggestedName = `${sourceName.replace(/\.adbak$/i, '')}.new-identity.adbak`;
    const outputHandle = await window.showSaveFilePicker({
      suggestedName,
      types: [{ description: '암호화 대화 백업', accept: { 'application/octet-stream': ['.adbak'] } }],
    });
    if (!isCurrent()) return;
    if (await sourceHandle.isSameEntry(outputHandle)) {
      if (isCurrent()) message.textContent = '원본 백업과 다른 새 파일을 선택하세요. 원본은 변경하지 않았습니다.';
      return;
    }
    if (!isCurrent()) return;
    saveStarted = true;
    writable = await outputHandle.createWritable();
    if (!isCurrent()) {
      await writable.abort();
      writable = null;
      return;
    }
    await writeBackupTransfer(output.transferId, output.size, writable, isCurrent);
    if (!isCurrent()) {
      await writable.abort();
      writable = null;
      return;
    }
    await writable.close();
    writable = null;
    if (!isCurrent()) return;

    const savedFile = await outputHandle.getFile();
    if (!isCurrent()) return;
    const verificationId = await uploadBackupFile(savedFile, isCurrent);
    const verification = await request('/api/history/backup-transfer', JSON.stringify({
      action: 'verify', transferId: verificationId, password,
    }));
    await request('/api/history/backup-transfer', JSON.stringify({ action: 'cleanup', transferId: verificationId })).catch(() => {});
    if (!isCurrent()) return;
    if (!verification.ok) throw new Error('saved backup verification failed');
    const result = await verification.json();
    if (!isCurrent()) return;
    await request('/api/history/backup-transfer', JSON.stringify({ action: 'cleanup', transferId: output.transferId })).catch(() => {});
    reprotectOutput = null;
    reprotectPassword = '';
    document.querySelector('#history-reprotect-save').disabled = true;
    const removeSource = window.confirm(
      `새 파일을 저장 위치에서 다시 읽어 확인했습니다 (${result.messageCount}개 메시지).\n\n원본 파일은 그대로 있습니다. 원본을 삭제하려면 Finder에서 직접 삭제해야 합니다. 원본을 직접 삭제하시겠습니까?`,
    );
    if (!isCurrent()) return;
    message.textContent = removeSource
      ? '새 백업 확인 완료. Finder에서 선택한 원본 파일만 직접 삭제하세요. 다른 사본은 별도로 관리해야 합니다.'
      : '새 백업 확인 완료. 원본 파일을 보존했습니다.';
    document.querySelector('#history-reprotect-source').textContent = '선택한 파일 없음';
    reprotectSourceHandle = null;
    reprotectSourceName = '';
  } catch (error) {
    if (writable) {
      try { await writable.abort(); } catch (_) { /* keep the original backup */ }
    }
    if (!isCurrent()) return;
    if (error.name !== 'AbortError') {
      if (saveStarted) {
        discardReprotectOutput();
        document.querySelector('#history-reprotect-save').disabled = true;
      }
      message.textContent = '새 파일을 저장하거나 다시 확인하지 못했습니다. 원본은 보존되어 있습니다. 새 파일은 확인되지 않은 상태입니다.';
    }
  }
});

async function reloadHistoryDetail() {
  const opened = await openHistory(selectedHistoryPeer);
  if (!opened) return false;
  await refreshHistoryList();
  return true;
}

async function submitHistoryDeletion(path, payload, peerId) {
  const ownerIdentityId = identityId.textContent.trim();
  if (!ownerIdentityId) return;
  const job = { operationId: newHistoryDeletionId(), identityId: ownerIdentityId, peerId };
  rememberHistoryDeletion(job);
  setHistoryDeletionBusy(true);
  message.textContent = '기록 삭제를 시작하고 있습니다.';
  try {
    const response = await request(path, JSON.stringify({ ...payload, operationId: job.operationId }));
    if (identityId.textContent.trim() !== ownerIdentityId) return;
    if (response.status !== 202) {
      forgetHistoryDeletion(ownerIdentityId, job.operationId);
      setHistoryDeletionBusy((readHistoryDeletionJobs()[ownerIdentityId] || []).length > 0);
      message.textContent = (await response.text()) || '기록 삭제 요청이 거부됐습니다.';
      return;
    }
    pollHistoryDeletion(job);
  } catch (_) {
    if (identityId.textContent.trim() === ownerIdentityId) {
      message.textContent = '요청 응답을 받지 못했습니다. 실제 처리 여부를 상태에서 확인하고 있습니다.';
      pollHistoryDeletion(job);
    }
  }
}

async function deleteHistoryRange(start, end, prompt) {
  if (!selectedHistoryPeer || !window.confirm(prompt)) return;
  await submitHistoryDeletion('/api/history/delete-range', {
    peerId: selectedHistoryPeer, start, end,
  }, selectedHistoryPeer);
}

document.querySelector('#delete-selected').addEventListener('click', async () => {
  if (!selectedHistoryIndices.size) return;
  const count = selectedHistoryIndices.size;
  if (!window.confirm(`선택한 메시지 ${count}개를 이 기기에서 삭제할까요?`)) return;
  await submitHistoryDeletion('/api/history/delete-messages', {
    peerId: selectedHistoryPeer,
    version: historyPageVersion,
    indices: [...selectedHistoryIndices],
  }, selectedHistoryPeer);
});

document.querySelector('#delete-range').addEventListener('click', async () => {
  const from = document.querySelector('#delete-from').value;
  const to = document.querySelector('#delete-to').value;
  if (!from || !to || from > to) { message.textContent = '올바른 시작일과 종료일을 선택하세요.'; return; }
  const start = Math.floor(new Date(`${from}T00:00:00`).getTime() / 1000);
  const end = Math.floor(new Date(`${to}T23:59:59.999`).getTime() / 1000);
  await deleteHistoryRange(start, end, `${from}부터 ${to}까지의 메시지를 이 기기에서 삭제할까요?`);
});

document.querySelector('#keep-recent').addEventListener('click', async () => {
  const days = Number(document.querySelector('#keep-days').value);
  if (!Number.isInteger(days) || days < 1 || days > 36500) {
    message.textContent = '보관할 기간을 1일 이상 입력하세요.';
    return;
  }
  const cutoff = Math.floor(Date.now() / 1000) - days * 86400;
  await deleteHistoryRange(0, cutoff, `최근 ${days}일 이전의 메시지를 이 기기에서 삭제할까요?`);
});

document.querySelector('#delete-conversation').addEventListener('click', async () => {
  if (!selectedHistoryPeer || !window.confirm('이 대화의 모든 기록을 이 기기에서 삭제할까요? 상대방 기록과 백업은 삭제되지 않습니다.')) return;
  const response = await request('/api/history/delete-conversation', selectedHistoryPeer);
  if (response.status === 409) {
    message.textContent = '먼저 해당 대화의 연결을 종료한 뒤 다시 시도하세요.';
    return;
  }
  if (!response.ok) {
    const detail = await response.text();
    message.textContent = detail || '대화를 삭제하지 못했습니다.';
    return;
  }
  selectedHistoryPeer = '';
  selectedHistoryMessages = [];
  selectedHistoryIndices.clear();
  show('active');
  await refreshHistoryList();
  message.textContent = '대화 기록을 삭제했습니다.';
});

restoreSession();
