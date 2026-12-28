"use strict";

/* ==========================================================================
   Cipherly — Password Generator logic
   --------------------------------------------------------------------------
   How the app works:
   1. Read the length slider and checkboxes to find the allowed characters.
   2. Build a random password with crypto.getRandomValues() — never Math.random().
   3. Update the screen: password, strength meter, and messages.
   4. Let the user copy the password to the clipboard.

   Nothing is saved to localStorage, cookies, or a server. The password only
   lives in this page's memory until the tab is refreshed or closed.
   ========================================================================== */

/* --------------------------------------------------------------------------
   1. Character sets and constants
   Each selected group adds its characters to the password "pool".
   Symbols exclude spaces and quote marks, which cause issues on some sites.
   -------------------------------------------------------------------------- */
const CHARACTER_SETS = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  numbers: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.?/~",
};

const MIN_LENGTH = 8;
const MAX_LENGTH = 32;
const EMPTY_MESSAGE = "Select at least one character type to generate a password.";
const COPY_SUCCESS_MESSAGE = "Password copied to clipboard.";
const COPY_ERROR_MESSAGE = "Couldn't copy automatically. Select the password and copy it manually.";

/* --------------------------------------------------------------------------
   2. Grab the elements we need from index.html
   -------------------------------------------------------------------------- */
const lengthSlider = document.getElementById("lengthSlider");
const lengthValue = document.getElementById("lengthValue");
const passwordDisplay = document.getElementById("passwordDisplay");
const passwordPanel = document.getElementById("passwordPanel");
const entropyBadge = document.getElementById("entropyBadge");
const strengthBadge = document.getElementById("strengthBadge");
const strengthBar = document.getElementById("strengthBar");
const strengthHint = document.getElementById("strengthHint");
const formMessage = document.getElementById("formMessage");
const formMessageText = document.getElementById("formMessageText");
const generateBtn = document.getElementById("generateBtn");
const generateIcon = document.getElementById("generateIcon");
const copyBtn = document.getElementById("copyBtn");
const copyBtnText = document.getElementById("copyBtnText");
const copyFeedback = document.getElementById("copyFeedback");

// The checkbox ids match the keys in CHARACTER_SETS (uppercase, lowercase, …).
const typeCheckboxes = [
  document.getElementById("uppercase"),
  document.getElementById("lowercase"),
  document.getElementById("numbers"),
  document.getElementById("symbols"),
];

/* --------------------------------------------------------------------------
   3. App state
   `password` is the only stored secret, and it stays in memory only.
   -------------------------------------------------------------------------- */
const state = {
  password: "",
  copyTimer: null,
};

/* --------------------------------------------------------------------------
   4. Secure random helpers (Web Crypto API)
   -------------------------------------------------------------------------- */

// A reusable one-number buffer for crypto.getRandomValues().
const randomBuffer = new Uint32Array(1);

/**
 * Return a fair random whole number between 0 and max - 1.
 *
 * crypto.getRandomValues() gives us secure random 32-bit numbers.
 * "Rejection sampling" discards the few values that would make some
 * characters slightly more likely than others, so every option is equally fair.
 */
function randomIndex(max) {
  const range = 0x100000000; // 2^32, the number of possible Uint32 values
  const limit = Math.floor(range / max) * max;
  let value;

  do {
    crypto.getRandomValues(randomBuffer);
    value = randomBuffer[0];
  } while (value >= limit);

  return value % max;
}

/** Pick one random character from a string of allowed characters. */
function randomCharacter(characters) {
  return characters[randomIndex(characters.length)];
}

/** Return the character sets that are currently checked. */
function getSelectedSets() {
  return typeCheckboxes
    .filter((checkbox) => checkbox.checked)
    .map((checkbox) => CHARACTER_SETS[checkbox.id]);
}

/* --------------------------------------------------------------------------
   5. Strength calculation
   We estimate entropy (in bits) from the password length and the total
   number of possible characters:

     entropy = length × log2(pool size)

   Rough guide used here:
   • under 50 bits  → Weak
   • 50 to 79 bits  → Medium
   • 80 bits or more → Strong
   -------------------------------------------------------------------------- */
function calculateStrength(length, poolSize) {
  const entropy = length * Math.log2(poolSize);
  const bits = Math.round(entropy);

  if (entropy < 50) {
    return {
      level: "weak",
      label: "Weak",
      bits,
      hint: "Too easy to guess — add length or more character types.",
    };
  }

  if (entropy < 80) {
    return {
      level: "medium",
      label: "Medium",
      bits,
      hint: "Reasonable, but a few more characters would make it stronger.",
    };
  }

  return {
    level: "strong",
    label: "Strong",
    bits,
    hint: "Excellent resistance to guessing. This one is ready to use.",
  };
}

/* --------------------------------------------------------------------------
   6. Updating the screen
   -------------------------------------------------------------------------- */

/** Show a freshly generated password and refresh the strength meter. */
function renderPassword(password, length, poolSize) {
  state.password = password;
  clearCopyStatus(); // A new password means any old "Copied!" state is stale.

  passwordDisplay.textContent = password;
  passwordDisplay.classList.remove("is-empty");

  // Restart the reveal animation each time a new password is shown.
  passwordDisplay.classList.remove("is-animating");
  void passwordDisplay.offsetWidth;
  passwordDisplay.classList.add("is-animating");

  copyBtn.disabled = false;

  const strength = calculateStrength(length, poolSize);
  passwordPanel.dataset.level = strength.level;
  strengthBadge.textContent = strength.label;
  strengthBadge.dataset.level = strength.level;
  strengthBar.dataset.level = strength.level;
  entropyBadge.textContent = `${strength.bits} bits`;
  strengthHint.textContent = strength.hint;
}

/** Show an error and a clean empty state when no character type is checked. */
function handleEmptySelection(shouldShake) {
  state.password = "";
  clearCopyStatus();

  passwordDisplay.classList.remove("is-animating");
  passwordDisplay.textContent = "—";
  passwordDisplay.classList.add("is-empty");
  copyBtn.disabled = true;

  passwordPanel.dataset.level = "none";
  strengthBadge.textContent = "—";
  strengthBadge.dataset.level = "none";
  strengthBar.dataset.level = "none";
  entropyBadge.textContent = "0 bits";
  strengthHint.textContent = "No character types selected. Choose at least one to see the strength.";

  showMessage(EMPTY_MESSAGE, shouldShake);
}

/** Show the warning banner, optionally shaking it to draw attention. */
function showMessage(text, shouldShake) {
  formMessageText.textContent = text;
  formMessage.hidden = false;

  if (shouldShake) {
    formMessage.classList.remove("is-shaking");
    void formMessage.offsetWidth; // Force a reflow so the shake can replay.
    formMessage.classList.add("is-shaking");
  } else {
    formMessage.classList.remove("is-shaking");
  }
}

/** Hide the warning banner once valid settings are restored. */
function hideMessage() {
  formMessage.hidden = true;
  formMessage.classList.remove("is-shaking");
}

/** Keep the slider badge, colour fill, and spoken value in sync. */
function updateLengthDisplay() {
  const length = Number(lengthSlider.value);
  const fillPercent = ((length - MIN_LENGTH) / (MAX_LENGTH - MIN_LENGTH)) * 100;

  lengthValue.textContent = String(length);
  lengthSlider.style.setProperty("--fill", `${fillPercent}%`);
  lengthSlider.setAttribute("aria-valuetext", `${length} characters`);
}

/* --------------------------------------------------------------------------
   7. Generating a password
   -------------------------------------------------------------------------- */
function generatePassword(shouldShake = false) {
  const selectedSets = getSelectedSets();

  // Rule: at least one character type must be selected.
  if (selectedSets.length === 0) {
    handleEmptySelection(shouldShake);
    return;
  }

  hideMessage();

  const length = Number(lengthSlider.value);
  const pool = selectedSets.join("");
  const characters = [];

  // Step 1: pick one character from every selected set. This guarantees the
  // finished password actually contains each type the user asked for.
  selectedSets.forEach((set) => {
    characters.push(randomCharacter(set));
  });

  // Step 2: fill the remaining slots from the combined pool.
  while (characters.length < length) {
    characters.push(randomCharacter(pool));
  }

  // Step 3: shuffle with the Fisher–Yates algorithm so the guaranteed
  // characters are not stuck at predictable positions.
  for (let i = characters.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    const temporary = characters[i];
    characters[i] = characters[j];
    characters[j] = temporary;
  }

  renderPassword(characters.join(""), length, pool.length);
}

/* --------------------------------------------------------------------------
   8. Copying to the clipboard
   -------------------------------------------------------------------------- */

/** Clear the "Copied!" button state, feedback text, and pending timer. */
function clearCopyStatus() {
  window.clearTimeout(state.copyTimer);
  state.copyTimer = null;
  copyBtn.classList.remove("is-copied");
  copyBtnText.textContent = "Copy Password";
  copyFeedback.textContent = "";
  copyFeedback.classList.remove("is-error");
}

/** Reset the copy button/feedback after a short delay. */
function scheduleCopyReset(delay) {
  window.clearTimeout(state.copyTimer);
  state.copyTimer = window.setTimeout(() => {
    copyBtn.classList.remove("is-copied");
    copyBtnText.textContent = "Copy Password";
    copyFeedback.textContent = "";
    copyFeedback.classList.remove("is-error");
    state.copyTimer = null;
  }, delay);
}

/**
 * Copy text using the modern Clipboard API, with a hidden-textarea fallback
 * for browsers or contexts where the Clipboard API is blocked.
 */
async function writeToClipboard(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch (error) {
      // Permission may be denied (for example inside some embedded views).
      // Fall through and try the older method below.
    }
  }

  const previousFocus = document.activeElement;
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.tabIndex = -1;
  textarea.style.position = "fixed";
  textarea.style.top = "0";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);

  textarea.focus();
  textarea.select();
  textarea.setSelectionRange(0, text.length);

  let copied = false;
  try {
    copied = document.execCommand("copy");
  } catch (error) {
    copied = false;
  }

  textarea.remove();

  // Put keyboard focus back where it was before the temporary textarea.
  if (previousFocus && typeof previousFocus.focus === "function") {
    previousFocus.focus({ preventScroll: true });
  }

  if (!copied) {
    throw new Error("Clipboard copy was blocked.");
  }
}

/** Copy the current password and show success or error feedback. */
async function copyPassword() {
  const passwordToCopy = state.password;
  if (!passwordToCopy) {
    return;
  }

  try {
    await writeToClipboard(passwordToCopy);

    // Ignore a slow copy that finished after the password had already changed.
    if (state.password !== passwordToCopy) {
      return;
    }

    clearCopyStatus();
    copyBtn.classList.add("is-copied");
    copyBtnText.textContent = "Copied!";
    copyFeedback.textContent = COPY_SUCCESS_MESSAGE;
    scheduleCopyReset(2200);
  } catch (error) {
    if (state.password !== passwordToCopy) {
      return;
    }

    clearCopyStatus();
    copyFeedback.textContent = COPY_ERROR_MESSAGE;
    copyFeedback.classList.add("is-error");
    scheduleCopyReset(4500);
  }
}

/* --------------------------------------------------------------------------
   9. Event listeners and start-up
   -------------------------------------------------------------------------- */

// Dragging the slider updates its label and previews a new password instantly.
lengthSlider.addEventListener("input", () => {
  updateLengthDisplay();
  generatePassword(false);
});

// Changing any character type also regenerates the password right away.
typeCheckboxes.forEach((checkbox) => {
  checkbox.addEventListener("change", () => {
    generatePassword(false);
  });
});

// The main button always creates a brand-new password.
generateBtn.addEventListener("click", () => {
  generateIcon.classList.remove("is-spinning");
  void generateIcon.getBoundingClientRect();
  generateIcon.classList.add("is-spinning");
  generatePassword(true);
});

generateIcon.addEventListener("animationend", () => {
  generateIcon.classList.remove("is-spinning");
});

copyBtn.addEventListener("click", copyPassword);

// Start-up: sync the slider UI, then create the first password.
updateLengthDisplay();
generatePassword(false);

