const crypto = require('crypto');
// Dollar-quoted SQL literal with a random tag (never in the text): file
// contents go into SQL safely without escaping rules.
function q(s) {
  let tag;
  do { tag = '$q' + crypto.randomBytes(4).toString('hex') + '$'; } while (String(s).includes(tag));
  return tag + String(s) + tag;
}
