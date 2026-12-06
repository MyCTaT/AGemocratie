function doPost(e) {
  const result = (ok, diagnostic) => ContentService.createTextOutput(JSON.stringify(diagnostic ? {ok, diagnostic} : {ok}))
    .setMimeType(ContentService.MimeType.JSON);
  let lock, stage, sentConfirmed=false;
  try {
    if (!e || !e.postData || e.postData.contents.length > 12000) return result(false);
    const envelope = JSON.parse(e.postData.contents);
    const secret = PropertiesService.getScriptProperties().getProperty('AG_MAIL_SECRET');
    if (!secret || secret.length < 32 || typeof envelope.payload !== 'string' ||
        !/^[0-9a-f]{64}$/.test(envelope.signature)) return result(false);
    const bytes = Utilities.computeHmacSha256Signature(envelope.payload, secret, Utilities.Charset.UTF_8);
    const expected = bytes.map((b) => ('0' + (b & 255).toString(16)).slice(-2)).join('');
    let mismatch = 0;
    for (let i = 0; i < 64; i++) mismatch |= expected.charCodeAt(i) ^ envelope.signature.charCodeAt(i);
    if (mismatch) return result(false);
    const p = JSON.parse(envelope.payload);

    if (p && p.action==='status') {
      if (!Number.isInteger(p.timestamp) || Math.abs(Date.now()/1000-p.timestamp)>300 ||
          !/^[0-9a-f]{48}$/.test(p.id) || Object.keys(p).some(key=>!['action','timestamp','id'].includes(key))) return result(false);
      stage='status';
      const expectedSender=PropertiesService.getScriptProperties().getProperty('AG_EXPECTED_SENDER');
      const sender=Gmail.Users.getProfile('me').emailAddress;
      const cleanup=ScriptApp.getProjectTriggers().some(trigger=>trigger.getHandlerFunction()==='nettoyerCopiesGmail');
      return result(Boolean(expectedSender && sender.toLowerCase()===expectedSender.toLowerCase() && cleanup), lireDiagnosticMail_());
    }
    if (!Number.isInteger(p.timestamp) || Math.abs(Date.now()/1000 - p.timestamp) > 300 ||
        typeof p.to !== 'string' || p.to.length > 254 ||
        !/^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(etu\.sorbonne-universite\.fr|sorbonne-universite\.fr)$/.test(p.to) ||
        !/^[0-9a-f]{48}$/.test(p.id) ||
        Object.keys(p).some(key => !['to', 'otp', 'timestamp', 'id'].includes(key)) ||
        typeof p.otp !== 'string' || !/^[0-9]{6}$/.test(p.otp)) return result(false);
    stage='lock';
    lock = LockService.getScriptLock();
    if (!lock.tryLock(10000)) { enregistrerDiagnosticMail_('busy',stage); return result(false); }
    const cache = CacheService.getScriptCache();
    if (cache.get(p.id)) { essayerNettoyageGmail_('AG_CLEANUP_'+p.id); return result(true); }
    if (pauseEnvoiMail_()) return result(false);
    stage='profile';
    const sender = Gmail.Users.getProfile('me').emailAddress;
    const expectedSender=PropertiesService.getScriptProperties().getProperty('AG_EXPECTED_SENDER');
    if (expectedSender && sender.toLowerCase()!==expectedSender.toLowerCase()) {
      enregistrerDiagnosticMail_('sender_mismatch',stage); return result(false);
    }
    const messageId = '<ag-verification-'+p.id+'@agemocratie.fr>';
    const raw = [
      'From: '+sender, 'To: '+p.to, 'Message-ID: '+messageId,
      'X-AGemocratie-Verification: otp-v1', 'X-AGemocratie-Request: '+p.id,
      'Subject: =?UTF-8?B?'+Utilities.base64Encode('AGémocratie — vérification de votre adresse',Utilities.Charset.UTF_8)+'?=',
      'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8',
      'Content-Transfer-Encoding: base64', '',
      Utilities.base64Encode('Votre code de vérification : '+p.otp+'\nValable 10 minutes. Ce code ne permet pas de voter. Ne le partagez pas.',Utilities.Charset.UTF_8)
    ].join('\r\n');
    stage='send';
    const sent = Gmail.Users.Messages.send({raw:Utilities.base64EncodeWebSafe(raw,Utilities.Charset.UTF_8)},'me');
    sentConfirmed=true;
    stage='post_send';
    let pending=false;
    try { cache.put(p.id, 'sent', 600); } catch (_) { pending=true; }
    const cleanupKey='AG_CLEANUP_'+p.id;
    const cleanupEntry={id:sent.id,messageId,requestId:p.id};
    try { PropertiesService.getScriptProperties().setProperty(cleanupKey,JSON.stringify(cleanupEntry)); }
    catch (_) { pending=true; }
    if (!essayerNettoyageGmail_(cleanupKey,cleanupEntry)) pending=true;
    enregistrerDiagnosticMail_('sent',pending ? 'post_send' : 'send');
    return result(true);
  } catch (error) {
    if (stage==='status') return result(false,{code:classerErreurMail_(error),stage});
    if (sentConfirmed) { enregistrerDiagnosticMail_('sent','post_send'); return result(true); }
    if (stage) enregistrerDiagnosticMail_(classerErreurMail_(error),stage,error);
    if (stage==='send' && !refusEnvoiCertain_(error)) return result(null);
    return result(false);
  } finally {
    try { if (lock && lock.hasLock()) lock.releaseLock(); } catch (_) {}
  }
}

function refusEnvoiCertain_(error) {
  const message=String(error && error.message || '').toLowerCase();
  if (/timeout|timed out|network|connection|internal error|backend error|service unavailable|temporarily unavailable|\b5\d\d\b/.test(message)) return false;
  return ['daily_send_limit','daily_service_limit','rate_limit','quota_limit','authorization'].includes(classerErreurMail_(error));
}

function classerErreurMail_(error) {
  const message=String(error && error.message || '').toLowerCase();
  if (/daily.*sending.*(?:quota|limit)|daily.*(?:quota|limit).*sending|(?:reached|exceeded).*(?:limit|quota).*sending (?:mail|email)/.test(message)) return 'daily_send_limit';
  if (/too many times for one day|daily.*(?:quota|limit)|(?:quota|limit).*per day|dailylimitexceeded/.test(message)) return 'daily_service_limit';
  if (/rate.?limit|too many requests|too many times in a short time|too many scripts running|concurrent/.test(message)) return 'rate_limit';
  if (/quota|resource_exhausted/.test(message)) return 'quota_limit';
  if (/authorization|authentication|permission|access denied|unauthorized|invalid_grant|login required|insufficient.*scope|not been used.*before|disabled/.test(message)) return 'authorization';
  if (/service unavailable|backend error|internal error|temporarily unavailable/.test(message)) return 'service_unavailable';
  return 'service_error';
}

function enregistrerDiagnosticMail_(code,stage,error) {
  try {
    const value={code,stage};
    const retry=String(error && error.message || '').match(/retry after\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)/i);
    const after=retry ? Math.ceil(Date.parse(retry[1])/60000)*60 : 0;
    const props=PropertiesService.getScriptProperties();
    if (after>Date.now()/1000 && after<Date.now()/1000+7*86400) {
      value.retry_after=after;props.setProperty('AG_MAIL_RETRY_AFTER',String(after));
    }
    if (code==='sent') props.deleteProperty('AG_MAIL_RETRY_AFTER');
    props.setProperty('AG_MAIL_DIAGNOSTIC',JSON.stringify(value));
  }
  catch (_) {}
}

function pauseEnvoiMail_() {
  const props=PropertiesService.getScriptProperties();
  const stored=props.getProperty('AG_MAIL_RETRY_AFTER');
  const retry=Number(stored==null ? lireDiagnosticMail_().retry_after || 0 : stored);
  if (!Number.isInteger(retry) || retry<=Date.now()/1000 || retry>=Date.now()/1000+7*86400) return false;
  if (stored==null) {
    try { props.setProperty('AG_MAIL_RETRY_AFTER',String(retry)); } catch (_) {}
  }
  return true;
}

function lireDiagnosticMail_() {
  try {
    const value=JSON.parse(PropertiesService.getScriptProperties().getProperty('AG_MAIL_DIAGNOSTIC') || 'null');
    const codes=['sent','busy','sender_mismatch','daily_send_limit','daily_service_limit','rate_limit','quota_limit','authorization','service_unavailable','service_error'];
    if (!value || !codes.includes(value.code) || !['lock','profile','send','post_send'].includes(value.stage)) return {code:'no_attempt',stage:'none'};
    const diagnostic={code:value.code,stage:value.stage};
    if (Number.isInteger(value.retry_after) && value.retry_after>0 && value.retry_after<Date.now()/1000+7*86400) diagnostic.retry_after=value.retry_after;
    const retry=Number(PropertiesService.getScriptProperties().getProperty('AG_MAIL_RETRY_AFTER'));
    if (Number.isInteger(retry) && retry>0 && retry<Date.now()/1000+7*86400) diagnostic.retry_after=retry;
    return diagnostic;
  } catch (_) { return {code:'diagnostic_unavailable',stage:'none'}; }
}

function essayerNettoyageGmail_(key,entry) {
  if (!/^AG_CLEANUP_[0-9a-f]{48}$/.test(key)) return false;
  try {
    const props=PropertiesService.getScriptProperties();
    if (!entry) {
      const stored=props.getProperty(key);
      if (!stored) return true;
      entry=JSON.parse(stored);
    }
    if (!entry || !/^[a-zA-Z0-9]+$/.test(entry.id) || entry.messageId!=='<ag-verification-'+key.substring(11)+'@agemocratie.fr>') return false;
    const message=Gmail.Users.Messages.get('me',entry.id,{format:'metadata',metadataHeaders:['Message-ID','X-AGemocratie-Verification','X-AGemocratie-Request','From','To']});
    const h={};
    for (const item of message.payload.headers || []) h[item.name.toLowerCase()]=item.value;
    const sender=Gmail.Users.getProfile('me').emailAddress.toLowerCase();
    const from=(h.from || '').match(/(?:^|<)([^<>\s]+@[^<>\s]+)>?$/);
    if (!Array.isArray(message.labelIds) || !message.labelIds.includes('SENT') ||
        (entry.requestId && (entry.requestId!==key.substring(11) || h['x-agemocratie-request']!==entry.requestId)) ||
        h['x-agemocratie-verification']!=='otp-v1' || !from || from[1].toLowerCase()!==sender ||
        !/^[^@\s,<>]+@(etu\.sorbonne-universite\.fr|sorbonne-universite\.fr)$/.test((h.to || '').toLowerCase())) return false;
    Gmail.Users.Messages.remove('me',entry.id);
    props.deleteProperty(key);
    return true;
  } catch (_) { return false; }
}

function nettoyerCopiesGmail() {
  const lock=LockService.getScriptLock();
  if (!lock.tryLock(10000)) return;
  try {
    const props=PropertiesService.getScriptProperties().getProperties();
    Object.keys(props).filter(key=>/^AG_CLEANUP_[0-9a-f]{48}$/.test(key)).slice(0,50).forEach(key=>essayerNettoyageGmail_(key));
  } finally { lock.releaseLock(); }
}

function installerNettoyageGmail() {
  Gmail.Users.getProfile('me');
  if (!ScriptApp.getProjectTriggers().some(trigger=>trigger.getHandlerFunction()==='nettoyerCopiesGmail'))
    ScriptApp.newTrigger('nettoyerCopiesGmail').timeBased().everyMinutes(1).create();
}
