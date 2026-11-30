/* SP Password Studio — core logic (no DOM here, so it can be tested in Node).
   All randomness comes from crypto.getRandomValues. Nothing is sent anywhere. */
(function (root) {
  'use strict';

  var UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  var LOWER = 'abcdefghijklmnopqrstuvwxyz';
  var DIGITS = '0123456789';
  var SYMBOLS = '!@#$%^&*()-_=+[]{};:,.<>?/~';
  var AMBIGUOUS = '0O1lI';

  /* The most commonly used passwords (public lists, e.g. NordPass / SplashData
     top-passwords). Used ONLY to warn the user — this is a small local list,
     not a breach database, and the UI says so. */
  var COMMON_PASSWORDS = [
    '123456','password','123456789','12345678','12345','1234567','123123','111111','1234567890',
    '1234','qwerty','abc123','password1','123456789','qwerty123','000000','iloveyou','123321',
    'admin','welcome','monkey','dragon','football','letmein','master','sunshine','princess','shadow',
    'superman','michael','696969','jesus','ninja','mustang','password123','123456a','qwertyuiop',
    '121212','654321','112233','555555','7777777','888888','12345678910','1qaz2wsx','aa123456',
    'passw0rd','charlie','donald','jordan','thomas','computer','michelle','jessica','pepper','daniel',
    '123qwe','qazwsx','zxcvbnm','asdfghjkl','1q2w3e4r','qwe123','123abc','abcd1234','solo','freedom',
    'whatever','trustno1','batman','starwars','hello','killer','george','andrew','robert','joshua',
    'secret','summer','autumn','winter','spring','flower','hockey','ranger','buster','soccer',
    'hunter','tigger','charlie1','maggie','snoopy','samantha','chocolate','cheese','ginger','cookie'
  ];

  var SEQUENCES = ['abcdefghijklmnopqrstuvwxyz', '0123456789', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

  function removeChars(str, chars) {
    var out = '';
    for (var i = 0; i < str.length; i++) {
      if (chars.indexOf(str[i]) === -1) out += str[i];
    }
    return out;
  }

  /* Uniform random integer in [0, n) using crypto.getRandomValues with
     rejection sampling (no modulo bias). */
  function randomInt(n) {
    if (typeof root.crypto === 'undefined' || !root.crypto.getRandomValues) {
      throw new Error('Secure random source (crypto.getRandomValues) is not available in this browser.');
    }
    var arr = new Uint32Array(1);
    var limit = 4294967296 - (4294967296 % n);
    var x;
    do {
      root.crypto.getRandomValues(arr);
      x = arr[0];
    } while (x >= limit);
    return x % n;
  }

  function shuffle(arr) {
    for (var i = arr.length - 1; i > 0; i--) {
      var j = randomInt(i + 1);
      var t = arr[i]; arr[i] = arr[j]; arr[j] = t;
    }
    return arr;
  }

  /* Build the usable character set from the options. */
  function buildCharset(opts) {
    var sets = [];
    if (opts.upper) sets.push(removeChars(UPPER, opts.excludeAmbiguous ? AMBIGUOUS : ''));
    if (opts.lower) sets.push(removeChars(LOWER, opts.excludeAmbiguous ? AMBIGUOUS : ''));
    if (opts.digits) sets.push(removeChars(DIGITS, opts.excludeAmbiguous ? AMBIGUOUS : ''));
    if (opts.symbols) sets.push(SYMBOLS);
    var all = sets.join('');
    return { sets: sets, all: all };
  }

  function generatePassword(length, opts) {
    var cs = buildCharset(opts);
    if (!cs.all) throw new Error('Choose at least one character type (uppercase, lowercase, digits or symbols).');
    if (opts.noRepeat && length > cs.all.length) {
      throw new Error('Cannot make a ' + length + '-character password with no repeated characters from a ' + cs.all.length + '-character set. Shorten the length or turn off "no repeated characters".');
    }
    var chars = [];
    /* Guarantee at least one character from every selected class. */
    cs.sets.forEach(function (set) {
      if (set.length) chars.push(set[randomInt(set.length)]);
    });
    while (chars.length < length) {
      var c = cs.all[randomInt(cs.all.length)];
      if (opts.noRepeat && chars.indexOf(c) !== -1) continue;
      chars.push(c);
    }
    return shuffle(chars).join('');
  }

  function entropyBits(length, charsetSize) {
    if (!charsetSize || charsetSize < 2) return 0;
    return length * Math.log2(charsetSize);
  }

  /* Average crack time at a stated guess rate (offline attack assumption).
     Returns seconds as a number; formatting is done by formatDuration. */
  function crackSeconds(entropy, guessesPerSecond) {
    var guesses = Math.pow(2, entropy - 1); /* on average half the keyspace */
    return guesses / guessesPerSecond;
  }

  function formatDuration(seconds) {
    if (!isFinite(seconds)) return 'effectively never (beyond any measurable time)';
    if (seconds < 1) return 'less than 1 second';
    var units = [
      ['year', 31557600], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]
    ];
    for (var i = 0; i < units.length; i++) {
      var value = seconds / units[i][1];
      if (value >= 1) {
        if (value >= 1e12) return 'more than a trillion ' + units[i][0] + 's';
        var rounded = value >= 100 ? Math.round(value) : Math.round(value * 10) / 10;
        return rounded.toLocaleString('en-US') + ' ' + units[i][0] + (rounded === 1 ? '' : 's');
      }
    }
    return 'less than 1 second';
  }

  function detectClasses(pw) {
    return {
      upper: /[A-Z]/.test(pw),
      lower: /[a-z]/.test(pw),
      digits: /[0-9]/.test(pw),
      symbols: /[^A-Za-z0-9]/.test(pw)
    };
  }

  function charsetSizeOf(pw) {
    var c = detectClasses(pw);
    var size = 0;
    if (c.upper) size += 26;
    if (c.lower) size += 26;
    if (c.digits) size += 10;
    if (c.symbols) size += 32; /* approximate printable-symbol set */
    return size;
  }

  function hasSequence(pw) {
    var lower = pw.toLowerCase();
    for (var s = 0; s < SEQUENCES.length; s++) {
      var seq = SEQUENCES[s];
      for (var i = 0; i <= seq.length - 3; i++) {
        if (lower.indexOf(seq.slice(i, i + 3)) !== -1) return true;
      }
    }
    return false;
  }

  function hasRepeat(pw) {
    return /(.)\1\1/.test(pw); /* same character 3+ times in a row */
  }

  function containsCommonWord(pw, words) {
    var lower = pw.toLowerCase();
    for (var i = 0; i < words.length; i++) {
      var w = words[i];
      if (w.length >= 4 && lower.indexOf(w) !== -1) return w;
    }
    return null;
  }

  /* Transparent strength scoring. Every point is explained in the returned
     checks list, so the user can see exactly why a score was given. */
  function strength(pw, words) {
    var checks = [];
    var score = 0;
    var isCommon = COMMON_PASSWORDS.indexOf(pw) !== -1 || COMMON_PASSWORDS.indexOf(pw.toLowerCase()) !== -1;

    var len = pw.length;
    var lenPoints = len >= 20 ? 30 : len >= 16 ? 25 : len >= 12 ? 20 : len >= 8 ? 10 : 0;
    score += lenPoints;
    checks.push({ name: 'Length: ' + len + ' characters', passed: len >= 12, detail: len >= 12 ? 'Good length (+' + lenPoints + ' points).' : len >= 8 ? 'Short — 12 or more characters is much stronger (+' + lenPoints + ' points).' : 'Too short — under 8 characters is weak (+0 points).' });

    var c = detectClasses(pw);
    var variety = (c.upper ? 1 : 0) + (c.lower ? 1 : 0) + (c.digits ? 1 : 0) + (c.symbols ? 1 : 0);
    var varietyPoints = variety * 10;
    score += varietyPoints;
    var used = [];
    if (c.upper) used.push('uppercase'); if (c.lower) used.push('lowercase');
    if (c.digits) used.push('digits'); if (c.symbols) used.push('symbols');
    checks.push({ name: 'Character variety: ' + variety + ' of 4 types', passed: variety >= 3, detail: 'Uses ' + (used.join(', ') || 'nothing yet') + ' (+' + varietyPoints + ' points).' });

    if (isCommon) {
      score = Math.min(score, 10);
      checks.push({ name: 'Not a commonly used password', passed: false, detail: 'This exact password is on the list of the most commonly used passwords. Attackers try it first — score capped at 10.' });
    } else {
      checks.push({ name: 'Not a commonly used password', passed: true, detail: 'Not found in the small built-in list of common passwords. (This list is small — it is not a full breach database.)' });
    }

    if (hasRepeat(pw)) {
      score -= 10;
      checks.push({ name: 'No repeated character runs', passed: false, detail: 'Contains the same character 3 or more times in a row (–10 points).' });
    } else {
      checks.push({ name: 'No repeated character runs', passed: true, detail: 'No character repeats 3 or more times in a row.' });
    }

    if (hasSequence(pw)) {
      score -= 10;
      checks.push({ name: 'No keyboard or alphabet sequences', passed: false, detail: 'Contains a sequence like "abc", "123" or "qwerty" (–10 points).' });
    } else {
      checks.push({ name: 'No keyboard or alphabet sequences', passed: true, detail: 'No obvious sequence found.' });
    }

    if (words) {
      var word = containsCommonWord(pw, words);
      if (word) {
        score -= 5;
        checks.push({ name: 'No common dictionary word', passed: false, detail: 'Contains the common word "' + word + '" (–5 points).' });
      } else {
        checks.push({ name: 'No common dictionary word', passed: true, detail: 'No common word from the built-in list found inside it.' });
      }
    }

    /* Clean-record bonus: a password with no weakness found at all earns
       +30, so a long password using all four character types can reach 100.
       Without this bonus the maximum possible score would only be 70. */
    var clean = !isCommon && !hasRepeat(pw) && !hasSequence(pw) && !(words && containsCommonWord(pw, words));
    if (clean) {
      score += 30;
      checks.push({ name: 'Clean record bonus', passed: true, detail: 'No weakness found in any check above (+30 points).' });
    } else {
      checks.push({ name: 'Clean record bonus', passed: false, detail: 'No bonus — at least one check above found a weakness (+0 points).' });
    }

    score = Math.max(0, Math.min(100, score));
    var label = score >= 80 ? 'Very strong' : score >= 60 ? 'Strong' : score >= 40 ? 'Fair' : score >= 20 ? 'Weak' : 'Very weak';
    return { score: score, label: label, isCommon: isCommon, checks: checks };
  }

  function generatePassphrase(words, count, separator, opts) {
    opts = opts || {};
    if (!words || words.length < 10) throw new Error('Word list is not available.');
    var out = [];
    for (var i = 0; i < count; i++) {
      var w = words[randomInt(words.length)];
      if (opts.capitalize) w = w.charAt(0).toUpperCase() + w.slice(1);
      out.push(w);
    }
    var phrase = out.join(separator);
    if (opts.appendNumber) phrase += separator + String(randomInt(90) + 10);
    return phrase;
  }

  function passphraseEntropy(count, wordListSize) {
    return count * Math.log2(wordListSize);
  }

  function generatePin(digits) {
    var pin = '';
    for (var i = 0; i < digits; i++) pin += String(randomInt(10));
    return pin;
  }

  function isCommonPassword(pw) {
    return COMMON_PASSWORDS.indexOf(pw) !== -1 || COMMON_PASSWORDS.indexOf(pw.toLowerCase()) !== -1;
  }

  root.SPPassword = {
    generatePassword: generatePassword,
    buildCharset: buildCharset,
    entropyBits: entropyBits,
    crackSeconds: crackSeconds,
    formatDuration: formatDuration,
    detectClasses: detectClasses,
    charsetSizeOf: charsetSizeOf,
    strength: strength,
    generatePassphrase: generatePassphrase,
    passphraseEntropy: passphraseEntropy,
    generatePin: generatePin,
    isCommonPassword: isCommonPassword,
    COMMON_PASSWORDS: COMMON_PASSWORDS,
    AMBIGUOUS: AMBIGUOUS
  };
})(typeof window !== 'undefined' ? window : globalThis);
