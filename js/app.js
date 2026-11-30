/* SP Password Studio — DOM wiring. All logic lives in js/modules/.
   History is kept in memory only (never localStorage) — a deliberate
   security choice, explained in the UI. */
(function () {
  'use strict';

  var P = window.SPPassword;
  var WORDS = window.SP_WORDS || [];
  var GUESSES_PER_SECOND = 10000000000; /* 10 billion/second, offline attack */
  var history = []; /* session-only */

  function $(id) { return document.getElementById(id); }

  function show(el, text) { el.textContent = text; el.classList.remove('hidden'); }
  function hide(el) { el.classList.add('hidden'); }

  function copyText(text, btn) {
    function done() {
      var original = btn.dataset.label || btn.textContent;
      btn.dataset.label = original;
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = original; }, 1500);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
    } else {
      fallbackCopy(text); done();
    }
  }
  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) { /* clipboard unavailable */ }
    document.body.removeChild(ta);
  }

  /* ---------- Password generator ---------- */
  var genOutput = $('genOutput'), genLength = $('genLength'), genLengthVal = $('genLengthVal');

  function genOptions() {
    return {
      upper: $('optUpper').checked,
      lower: $('optLower').checked,
      digits: $('optDigits').checked,
      symbols: $('optSymbols').checked,
      excludeAmbiguous: $('optAmbiguous').checked,
      noRepeat: $('optNoRepeat').checked
    };
  }

  function generate() {
    var opts = genOptions();
    var len = parseInt(genLength.value, 10);
    try {
      var pw = P.generatePassword(len, opts);
      var cs = P.buildCharset(opts);
      var bits = P.entropyBits(len, cs.all.length);
      var seconds = P.crackSeconds(bits, GUESSES_PER_SECOND);
      genOutput.textContent = pw;
      genOutput.classList.remove('placeholder');
      genOutput.dataset.password = pw;
      $('genCharset').textContent = cs.all.length + ' characters';
      $('genEntropy').textContent = Math.round(bits * 10) / 10 + ' bits';
      $('genCrack').textContent = P.formatDuration(seconds);
      hide($('genError'));
      addToHistory(pw, 'Password · ' + len + ' chars');
    } catch (err) {
      show($('genError'), err.message);
    }
  }

  function toggleVisibility(outputEl, btn) {
    var pw = outputEl.dataset.password || '';
    if (!pw) return;
    var hidden = outputEl.dataset.masked === '1';
    if (hidden) {
      outputEl.textContent = pw;
      outputEl.dataset.masked = '0';
      btn.textContent = 'Hide';
    } else {
      outputEl.textContent = '•'.repeat(Math.min(pw.length, 24));
      outputEl.dataset.masked = '1';
      btn.textContent = 'Show';
    }
  }

  /* ---------- Strength checker ---------- */
  var strengthInput = $('strengthInput');

  function checkStrength() {
    var pw = strengthInput.value;
    var resultEl = $('strengthResult');
    if (!pw) {
      hide(resultEl);
      return;
    }
    var res = P.strength(pw, WORDS);
    var size = P.charsetSizeOf(pw);
    var bits = P.entropyBits(pw.length, size);
    show(resultEl);
    var fill = $('strengthFill');
    fill.style.width = res.score + '%';
    fill.style.background = res.score >= 80 ? 'var(--good)' : res.score >= 60 ? '#a3e635' : res.score >= 40 ? 'var(--warn)' : 'var(--bad)';
    $('strengthLabel').textContent = res.label;
    $('strengthScore').textContent = res.score + ' / 100 · about ' + (Math.round(bits * 10) / 10) + ' bits of entropy';
    var list = $('strengthChecks');
    list.innerHTML = '';
    res.checks.forEach(function (c) {
      var li = document.createElement('li');
      li.className = c.passed ? 'pass' : 'fail';
      var mark = document.createElement('span');
      mark.className = 'mark';
      mark.innerHTML = c.passed
        ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m4 12.5 5 5L20 6.5"/></svg>'
        : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>';
      li.appendChild(mark);
      var name = document.createElement('strong');
      name.textContent = c.name;
      li.appendChild(name);
      var detail = document.createElement('small');
      detail.textContent = c.detail;
      li.appendChild(detail);
      list.appendChild(li);
    });
    var warn = $('strengthWarn');
    if (res.isCommon) {
      show(warn, 'Warning: this exact password is one of the most commonly used passwords. Change it — attackers try it first.');
    } else {
      hide(warn);
    }
  }

  /* ---------- Passphrase generator ---------- */
  var ppOutput = $('ppOutput'), ppWords = $('ppWords'), ppWordsVal = $('ppWordsVal');

  function generatePassphrase() {
    var count = parseInt(ppWords.value, 10);
    var sep = $('ppSep').value;
    var phrase = P.generatePassphrase(WORDS, count, sep, {
      capitalize: $('ppCapitalize').checked,
      appendNumber: $('ppNumber').checked
    });
    var bits = P.passphraseEntropy(count, WORDS.length);
    ppOutput.textContent = phrase;
    ppOutput.classList.remove('placeholder');
    ppOutput.dataset.password = phrase;
    $('ppEntropy').textContent = Math.round(bits * 10) / 10 + ' bits (' + count + ' words × ' + (Math.round(Math.log2(WORDS.length) * 100) / 100) + ' bits)';
    $('ppCrack').textContent = P.formatDuration(P.crackSeconds(bits, GUESSES_PER_SECOND));
    addToHistory(phrase, 'Passphrase · ' + count + ' words');
  }

  /* ---------- Common-password / breach-honesty check ---------- */
  function checkBreach() {
    var pw = $('breachInput').value;
    var res = $('breachResult');
    if (!pw) { hide(res); return; }
    if (P.isCommonPassword(pw)) {
      res.className = 'notice bad';
      show(res, 'Found in the local common-password list. This password is used by huge numbers of people and is one of the first guesses in any attack. Do not use it.');
    } else {
      res.className = 'notice good';
      show(res, 'Not in this small local list of about ' + P.COMMON_PASSWORDS.length + ' common passwords. That does NOT mean it has never appeared in a data breach — a full breach check needs an external service (for example Have I Been Pwned), which this fully offline tool does not do. If you want a full check, search for "Have I Been Pwned" and check there.');
    }
  }

  /* ---------- PIN generator ---------- */
  function generatePin(digits) {
    var pin = P.generatePin(digits);
    var out = $('pinOutput');
    out.textContent = pin;
    out.classList.remove('placeholder');
    out.dataset.password = pin;
    addToHistory(pin, 'PIN · ' + digits + ' digits');
  }

  /* ---------- Session-only history ---------- */
  var historyList = $('historyList'), historyEmpty = $('historyEmpty');

  function addToHistory(value, tag) {
    history.unshift({ value: value, tag: tag });
    if (history.length > 20) history.length = 20;
    renderHistory();
  }

  function renderHistory() {
    historyList.innerHTML = '';
    if (!history.length) {
      historyEmpty.classList.remove('hidden');
      return;
    }
    historyEmpty.classList.add('hidden');
    history.forEach(function (item) {
      var li = document.createElement('li');
      var code = document.createElement('code');
      code.textContent = item.value;
      var tag = document.createElement('span');
      tag.className = 'tag';
      tag.textContent = item.tag;
      var copy = document.createElement('button');
      copy.type = 'button';
      copy.className = 'btn btn-ghost btn-sm';
      copy.textContent = 'Copy';
      copy.addEventListener('click', function () { copyText(item.value, copy); });
      li.appendChild(code); li.appendChild(tag); li.appendChild(copy);
      historyList.appendChild(li);
    });
  }

  /* ---------- Wire up ---------- */
  document.addEventListener('DOMContentLoaded', function () {
    genLength.addEventListener('input', function () { genLengthVal.textContent = genLength.value + ' characters'; });
    ppWords.addEventListener('input', function () { ppWordsVal.textContent = ppWords.value + ' words'; });
    $('generateBtn').addEventListener('click', generate);
    ['optUpper', 'optLower', 'optDigits', 'optSymbols', 'optAmbiguous', 'optNoRepeat'].forEach(function (id) {
      $(id).addEventListener('change', generate);
    });
    $('genCopyBtn').addEventListener('click', function () {
      if (genOutput.dataset.password) copyText(genOutput.dataset.password, this);
    });
    $('genToggleBtn').addEventListener('click', function () { toggleVisibility(genOutput, this); });

    strengthInput.addEventListener('input', checkStrength);
    $('strengthToggle').addEventListener('click', function () {
      strengthInput.type = strengthInput.type === 'password' ? 'text' : 'password';
      this.textContent = strengthInput.type === 'password' ? 'Show' : 'Hide';
    });

    $('ppGenerateBtn').addEventListener('click', generatePassphrase);
    $('ppCopyBtn').addEventListener('click', function () {
      if (ppOutput.dataset.password) copyText(ppOutput.dataset.password, this);
    });
    $('ppToggleBtn').addEventListener('click', function () { toggleVisibility(ppOutput, this); });

    $('breachCheckBtn').addEventListener('click', checkBreach);
    $('breachInput').addEventListener('keydown', function (e) { if (e.key === 'Enter') checkBreach(); });

    document.querySelectorAll('[data-pin]').forEach(function (btn) {
      btn.addEventListener('click', function () { generatePin(parseInt(btn.dataset.pin, 10)); });
    });
    $('pinCopyBtn').addEventListener('click', function () {
      if ($('pinOutput').dataset.password) copyText($('pinOutput').dataset.password, this);
    });

    $('clearHistoryBtn').addEventListener('click', function () {
      history = [];
      renderHistory();
    });

    generate(); /* one password ready on load */
  });
})();
