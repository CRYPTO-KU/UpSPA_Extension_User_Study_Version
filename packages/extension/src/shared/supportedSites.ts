import { normalizePasswordPolicy, type PasswordPolicy } from './passwordPolicy';

export type PrototypeSiteDifficulty = 'easy' | 'medium' | 'hard';
export type PrototypePolicySource = 'official' | 'signup-page-observed' | 'conservative-prototype';
export type PrototypeStudyRisk = 'standard' | 'high-risk-detection-only';

export type SupportedPrototypeSite = {
  id: string;
  label: string;
  hostnames: string[];
  /** Stable origin used when deriving or looking up this provider's credentials. */
  credentialOrigin: string;
  signupUrl: string;
  /** Official account-acquisition/help information for existing-account-only providers. */
  registrationInfoUrl?: string;
  loginUrl: string;
  passwordChangeUrl?: string;
  signupUrls?: string[];
  loginUrls?: string[];
  passwordChangeUrls?: string[];
  sharedAuthPage?: boolean;
  /** False when the provider has no ordinary browser account-registration flow. */
  registrationSupported?: boolean;
  /** Marks providers that may be structurally audited but must not receive real study credentials. */
  studyRisk?: PrototypeStudyRisk;
  credentialMode?: 'password' | 'password-or-federated' | 'passwordless';
  multiStep: {
    login: boolean;
    signup: boolean;
    passwordChange: boolean;
  };
  difficulty: PrototypeSiteDifficulty;
  policySource: PrototypePolicySource;
  policyNote: string;
  policy: PasswordPolicy;
  fieldHints?: {
    username?: string[];
    registrationUsername?: string[];
    email?: string[];
    password?: string[];
    newPassword?: string[];
    oldPassword?: string[];
    submit?: string[];
  };
};

type SupportedPrototypeSiteDefinition = Omit<
  SupportedPrototypeSite,
  'credentialOrigin' | 'multiStep'
> & {
  credentialOrigin?: string;
  multiStep?: SupportedPrototypeSite['multiStep'];
};

const COMMON_SYMBOLS = '!@#$%^&*';

// Conservative relaxed policy for the user-testing version.
// It intentionally avoids symbols by default because several real websites are inconsistent
// about which special characters they accept. A 20-character mixed-case alphanumeric
// password usually passes common min-length and character-class requirements while avoiding
// max-length problems on sites that cap passwords at 20 characters.
export const relaxed20Policy: PasswordPolicy = normalizePasswordPolicy({
  minLen: 16,
  maxLen: 20,
  requireUpper: true,
  requireLower: true,
  requireDigit: true,
  requireSymbol: false,
  allowedSymbols: COMMON_SYMBOLS,
  forbidWhitespace: true,
  forbiddenSubstrings: [],
  source: ['domain-quirk'],
});

export const githubPolicy: PasswordPolicy = normalizePasswordPolicy({
  minLen: 15,
  maxLen: 20,
  requireUpper: false,
  requireLower: false,
  requireDigit: false,
  requireSymbol: false,
  allowedSymbols: COMMON_SYMBOLS,
  forbidWhitespace: true,
  forbiddenSubstrings: [],
  source: ['domain-quirk'],
});

export const googlePolicy: PasswordPolicy = normalizePasswordPolicy({
  minLen: 12,
  maxLen: 20,
  requireUpper: true,
  requireLower: true,
  requireDigit: true,
  requireSymbol: false,
  allowedSymbols: COMMON_SYMBOLS,
  forbidWhitespace: true,
  forbiddenSubstrings: [],
  source: ['domain-quirk'],
});

export const applePolicy: PasswordPolicy = normalizePasswordPolicy({
  minLen: 8,
  maxLen: 20,
  requireUpper: true,
  requireLower: true,
  requireDigit: true,
  requireSymbol: false,
  allowedSymbols: COMMON_SYMBOLS,
  forbidWhitespace: true,
  forbiddenSubstrings: [],
  source: ['domain-quirk'],
});

export const drPolicy: PasswordPolicy = normalizePasswordPolicy({
  minLen: 6,
  maxLen: 16,
  requireUpper: false,
  requireLower: true,
  requireDigit: true,
  requireSymbol: false,
  allowedSymbols: COMMON_SYMBOLS,
  forbidWhitespace: true,
  forbiddenSubstrings: [],
  source: ['domain-quirk'],
});

export const n11Policy: PasswordPolicy = normalizePasswordPolicy({
  minLen: 8,
  maxLen: 15,
  requireUpper: true,
  requireLower: true,
  requireDigit: true,
  requireSymbol: false,
  allowedSymbols: COMMON_SYMBOLS,
  forbidWhitespace: true,
  forbiddenSubstrings: [],
  source: ['domain-quirk'],
});

const SUPPORTED_PROTOTYPE_SITE_DEFINITIONS: SupportedPrototypeSiteDefinition[] = [
  {
    id: 'google',
    label: 'Google / Gmail',
    hostnames: ['accounts.google.com', 'google.com', 'gmail.com'],
    signupUrl: 'https://accounts.google.com/signup',
    loginUrl: 'https://accounts.google.com/signin',
    passwordChangeUrl: 'https://myaccount.google.com/signinoptions/password',
    difficulty: 'hard',
    policySource: 'official',
    policyNote: 'Google allows ASCII letters/numbers/symbols, rejects weak/reused passwords and leading/trailing blank spaces; registry uses 20-char mixed alphanumeric.',
    policy: googlePolicy,
    fieldHints: {
      username: [
        'input[name="identifier"][type="email"]',
        'input[autocomplete~="username"][type="email"]',
      ],
      password: [
        'input[name="Passwd"][type="password"]',
        'input[autocomplete="current-password"][type="password"]',
      ],
      newPassword: [
        'input[name="Passwd"][type="password"]',
        'input[name="password"][autocomplete="new-password"][type="password"]',
      ],
    },
  },
  {
    id: 'apple',
    label: 'Apple Account / iCloud',
    hostnames: ['appleid.apple.com', 'account.apple.com', 'idmsa.apple.com', 'icloud.com'],
    signupUrl: 'https://account.apple.com/account',
    loginUrl: 'https://account.apple.com/sign-in',
    loginUrls: ['https://idmsa.apple.com/appleauth/auth/signin'],
    passwordChangeUrl: 'https://account.apple.com/account/manage',
    difficulty: 'hard',
    policySource: 'official',
    policyNote: 'Apple Account traditionally requires at least 8 chars with uppercase, lowercase, and number; registry uses 20-char compatible candidate.',
    policy: applePolicy,
    fieldHints: {
      // The sign-in widget is hosted in an idmsa.apple.com iframe. Content
      // scripts run in that frame and can use these audited IDs directly.
      username: ['input#account_name_text_field[autocomplete~="username"]'],
      email: ['input[name="appleId"][type="email"]'],
      password: ['input#password_text_field[type="password"]'],
      newPassword: [
        'input[name="password"][autocomplete="new-password"][type="password"]',
        'input[name="confirmPassword"][type="password"]',
      ],
    },
  },
  {
    id: 'facebook',
    label: 'Facebook',
    hostnames: ['facebook.com', 'www.facebook.com'],
    signupUrl: 'https://www.facebook.com/r.php',
    loginUrl: 'https://www.facebook.com/login/',
    passwordChangeUrl: 'https://www.facebook.com/settings?tab=security',
    difficulty: 'hard',
    policySource: 'conservative-prototype',
    policyNote: 'Meta pages often block automated access; use relaxed20Policy and validate in manual user testing.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input[name="email"]'],
      email: ['input[name="email"]'],
      password: ['input[name="pass"][type="password"]'],
    },
  },
  {
    id: 'instagram',
    label: 'Instagram',
    hostnames: ['instagram.com', 'www.instagram.com'],
    signupUrl: 'https://www.instagram.com/accounts/emailsignup/',
    loginUrl: 'https://www.instagram.com/accounts/login/',
    passwordChangeUrl: 'https://www.instagram.com/accounts/password/change/',
    difficulty: 'hard',
    policySource: 'conservative-prototype',
    policyNote: 'Meta/Instagram signup is JS-heavy; use relaxed20Policy and validate manually.',
    policy: relaxed20Policy,
    fieldHints: {
      // Instagram's sign-up username is intentionally type="search". Keep this
      // selector exact so it does not weaken the global search-field guard.
      username: [
        'input[type="search"][placeholder="Username"]',
        'input[autocomplete~="username"]',
      ],
      registrationUsername: ['input[type="search"][placeholder="Username"]'],
      email: ['input[name="emailOrPhone"]'],
      password: ['input[name="pass"][type="password"]'],
    },
  },
  {
    id: 'overleaf',
    label: 'Overleaf',
    hostnames: ['overleaf.com', 'www.overleaf.com'],
    signupUrl: 'https://www.overleaf.com/register',
    loginUrl: 'https://www.overleaf.com/login',
    passwordChangeUrl: 'https://www.overleaf.com/user/settings',
    difficulty: 'easy',
    policySource: 'official',
    policyNote: 'Overleaf requires at least 8 characters and rejects common passwords or passwords containing parts of the email address; the registry uses a 16-20 character mixed-case alphanumeric candidate.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input#email[name="email"][type="email"][autocomplete~="username"]'],
      email: ['input#email[name="email"][type="email"][autocomplete~="username"]'],
      password: ['input#password[name="password"][type="password"][autocomplete="current-password"]'],
      newPassword: ['input#password[name="password"][type="password"][autocomplete="new-password"]'],
    },
  },
  {
    id: 'linkedin',
    label: 'LinkedIn',
    hostnames: ['linkedin.com', 'www.linkedin.com'],
    signupUrl: 'https://www.linkedin.com/signup',
    loginUrl: 'https://www.linkedin.com/login',
    passwordChangeUrl: 'https://www.linkedin.com/psettings/change-password',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy; LinkedIn may require additional verification.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input[autocomplete~="username"]:not([type="search"])'],
      password: ['input[autocomplete="current-password"][type="password"]'],
    },
  },
  {
    id: 'github',
    label: 'GitHub',
    hostnames: ['github.com'],
    signupUrl: 'https://github.com/signup',
    loginUrl: 'https://github.com/login',
    passwordChangeUrl: 'https://github.com/settings/security',
    difficulty: 'medium',
    policySource: 'official',
    policyNote: 'Official policy: 15+ chars, or 8+ chars with a number and lowercase letter. Registry chooses 15-20 chars.',
    policy: githubPolicy,
    fieldHints: {
      username: [
        'input#login_field[name="login"]',
        'input[name="login"][autocomplete~="username"]',
      ],
      registrationUsername: [
        'input#login[name="user[login]"]',
        'input[name="user[login]"][autocomplete~="username"]',
      ],
      email: [
        'input#email[name="user[email]"][type="email"]',
        'input[name="user[email]"][autocomplete~="email"]',
      ],
      password: [
        'input[name="user[password]"][type="password"]',
        'input[name="password"][autocomplete="current-password"][type="password"]',
      ],
    },
  },
  {
    id: 'n11',
    label: 'n11',
    hostnames: ['n11.com', 'www.n11.com'],
    signupUrl: 'https://www.n11.com/uye-ol',
    loginUrl: 'https://www.n11.com/giris-yap',
    difficulty: 'medium',
    policySource: 'signup-page-observed',
    policyNote: 'The current n11 sign-up page requires 8-15 characters with at least one uppercase letter, one lowercase letter, and one digit.',
    policy: n11Policy,
    fieldHints: {
      username: ['input#email[name="email"]'],
      email: ['input#email[name="email"]'],
      password: ['input#password[name="password"][type="password"]'],
      newPassword: ['input#password[name="password"][type="password"]'],
    },
  },
  {
    id: 'biletinial',
    label: 'Biletinial',
    hostnames: ['biletinial.com', 'www.biletinial.com'],
    signupUrl: 'https://biletinial.com/tr-tr/WebLogin/Register?lang=tr',
    loginUrl: 'https://biletinial.com/tr-tr/WebLogin',
    difficulty: 'easy',
    policySource: 'signup-page-observed',
    policyNote: 'The current registration page requires 8-24 characters with uppercase and lowercase letters and warns against personal information; the compatible registry candidate also includes a digit.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input[name="UserName"][type="email"]'],
      email: ['input[name="Email"][type="email"]'],
      password: ['input#inpPassword[name="inpPassword"][type="password"]'],
      newPassword: [
        'input#new_password_input[name="Password"][type="password"]',
        'input#new_password_confirm[name="PasswordApprove"][type="password"]',
      ],
    },
  },
  {
    id: 'stackoverflow',
    label: 'Stack Overflow',
    hostnames: ['stackoverflow.com', 'stackexchange.com'],
    signupUrl: 'https://stackoverflow.com/users/signup',
    loginUrl: 'https://stackoverflow.com/users/login',
    passwordChangeUrl: 'https://stackoverflow.com/users/account-info',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'May block automated scraping; use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input#email'],
      email: ['input#email'],
      password: ['input#password[type="password"]'],
      newPassword: ['input#password[type="password"][autocomplete="new-password"]'],
    },
  },
  {
    id: 'reddit',
    label: 'Reddit',
    hostnames: ['reddit.com', 'www.reddit.com'],
    signupUrl: 'https://www.reddit.com/register/',
    loginUrl: 'https://www.reddit.com/login/',
    passwordChangeUrl: 'https://www.reddit.com/settings/account',
    difficulty: 'medium',
    policySource: 'signup-page-observed',
    policyNote: 'Static signup page exposes username/password step but no explicit policy text; use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      // Current accessibility exposes the staged account field, but the input
      // is not queryable in the top document. These strict semantic selectors
      // are safe fallbacks for an open-shadow/input implementation.
      username: ['input[name="username"][autocomplete~="username"]'],
      registrationUsername: ['input[name="username"][autocomplete~="username"]'],
      email: ['input[name="email"][autocomplete~="email"]'],
      password: ['input[name="password"][autocomplete="current-password"][type="password"]'],
      newPassword: ['input[name="password"][autocomplete="new-password"][type="password"]'],
    },
  },
  {
    id: 'discord',
    label: 'Discord',
    hostnames: ['discord.com'],
    signupUrl: 'https://discord.com/register',
    loginUrl: 'https://discord.com/login',
    passwordChangeUrl: 'https://discord.com/channels/@me',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'JS app; use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input[name="email"][autocomplete~="username"]'],
      registrationUsername: ['input[name="username"][autocomplete~="username"]'],
      email: ['input[name="email"][type="email"]'],
      password: ['input[name="password"][autocomplete="current-password"][type="password"]'],
      newPassword: ['input[name="password"][autocomplete="new-password"][type="password"]'],
    },
  },
  {
    id: 'zoom',
    label: 'Zoom',
    hostnames: ['zoom.us'],
    signupUrl: 'https://zoom.us/signup',
    loginUrl: 'https://zoom.us/signin',
    passwordChangeUrl: 'https://zoom.us/profile',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy; Zoom may enforce extra anti-reuse/security checks.',
    policy: relaxed20Policy,
    fieldHints: {
      // Audited login identifier. Deliberately excludes signup #year, which is
      // a date-of-birth pre-stage rather than an account identifier.
      username: ['input#email[name="account"]'],
    },
  },
  {
    id: 'dropbox',
    label: 'Dropbox',
    hostnames: ['dropbox.com', 'www.dropbox.com'],
    signupUrl: 'https://www.dropbox.com/register',
    loginUrl: 'https://www.dropbox.com/login',
    passwordChangeUrl: 'https://www.dropbox.com/account/security',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input[name="susi_email"]'],
      email: ['input[name="susi_email"]'],
      password: ['input[name="login_password"][type="password"]'],
      newPassword: ['input[name="susi_password"][type="password"]'],
    },
  },
  {
    id: 'box',
    label: 'Box',
    hostnames: ['box.com', 'account.box.com'],
    signupUrl: 'https://account.box.com/signup/n/personal?tc=annual',
    loginUrl: 'https://account.box.com/login',
    signupUrls: ['https://account.box.com/signup/personal'],
    passwordChangeUrl: 'https://account.box.com/account',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: [
        'input#login-email',
        'input[name="email"][type="text"]',
      ],
      email: ['input[name="email"][type="text"]'],
      password: ['input[name="password"][type="password"]'],
      newPassword: ['input[name="password"][type="password"]'],
    },
  },
  {
    id: 'adobe',
    label: 'Adobe',
    hostnames: ['adobe.com', 'auth.services.adobe.com'],
    signupUrl: 'https://auth.services.adobe.com/en_US/deeplink.html#/register',
    loginUrl: 'https://auth.services.adobe.com/en_US/deeplink.html#/signin',
    signupUrls: ['https://account.adobe.com/'],
    loginUrls: ['https://account.adobe.com/'],
    sharedAuthPage: true,
    passwordChangeUrl: 'https://account.adobe.com/security',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy; validate manually because Adobe may reject breached/weak candidates.',
    policy: relaxed20Policy,
    fieldHints: {
      username: [
        'input#EmailPage-EmailField[name="username"][autocomplete~="email"]',
      ],
      email: [
        'input#EmailPage-EmailField[name="username"][autocomplete~="email"]',
      ],
      password: ['input#PasswordPage-PasswordField[type="password"]'],
    },
  },
  {
    id: 'spotify',
    label: 'Spotify',
    hostnames: ['spotify.com', 'www.spotify.com', 'accounts.spotify.com'],
    signupUrl: 'https://www.spotify.com/signup',
    loginUrl: 'https://accounts.spotify.com/login',
    signupUrls: ['https://www.spotify.com/*/signup'],
    loginUrls: ['https://accounts.spotify.com/*/login'],
    passwordChangeUrl: 'https://www.spotify.com/account/change-password/',
    difficulty: 'easy',
    policySource: 'signup-page-observed',
    policyNote: 'Signup is multi-step; static page starts with email and later password. Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input#username'],
    },
  },
  {
    id: 'netflix',
    label: 'Netflix',
    hostnames: ['netflix.com', 'www.netflix.com'],
    signupUrl: 'https://www.netflix.com/signup',
    loginUrl: 'https://www.netflix.com/login',
    passwordChangeUrl: 'https://www.netflix.com/password',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Payment-oriented onboarding; use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input[name="userLoginId"]'],
      password: ['input[name="password"][type="password"]'],
    },
  },
  {
    id: 'amazon',
    label: 'Amazon',
    hostnames: ['amazon.com', 'www.amazon.com'],
    signupUrl: 'https://www.amazon.com/ap/register?openid.return_to=https%3A%2F%2Fwww.amazon.com%2F&openid.assoc_handle=usflex&openid.mode=checkid_setup&openid.ns=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0',
    loginUrl: 'https://www.amazon.com/gp/sign-in.html?openid.return_to=https%3A%2F%2Fwww.amazon.com%2F',
    signupUrls: ['https://www.amazon.com/ap/register'],
    loginUrls: ['https://www.amazon.com/ap/signin'],
    passwordChangeUrl: 'https://www.amazon.com/ap/cnep',
    difficulty: 'hard',
    policySource: 'conservative-prototype',
    policyNote: 'Amazon requires OpenID parameters on a direct registration route and is region/anti-automation sensitive; use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: [
        'input#ap_email_login[name="email"]',
        'input#ap_email[name="email"]',
      ],
      password: ['input#ap_password[name="password"]'],
      newPassword: [
        'input#ap_password[name="password"]',
        'input#ap_password_check[name="passwordCheck"]',
      ],
    },
  },
  {
    id: 'ebay',
    label: 'eBay',
    hostnames: ['ebay.com', 'www.ebay.com', 'reg.ebay.com', 'signup.ebay.com'],
    signupUrl: 'https://signup.ebay.com/pa/crte',
    loginUrl: 'https://signin.ebay.com/',
    signupUrls: ['https://reg.ebay.com/reg/PartialReg'],
    passwordChangeUrl: 'https://accountsettings.ebay.com/profile',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: [
        'input#Email[name="Email"]',
        'input#userid[name="userid"]',
      ],
      password: ['input#password[name="password"]'],
      newPassword: ['input#password[name="password"][autocomplete="new-password"]'],
    },
  },
  {
    id: 'dr',
    label: 'D&R',
    hostnames: ['dr.com.tr', 'www.dr.com.tr'],
    signupUrl: 'https://www.dr.com.tr/uyeol',
    loginUrl: 'https://www.dr.com.tr/login',
    difficulty: 'easy',
    policySource: 'signup-page-observed',
    policyNote: 'The current D&R sign-up form requires 6-16 characters with at least one letter and one digit.',
    policy: drPolicy,
    fieldHints: {
      username: ['form.js-form-signin input[name="email"][type="email"]'],
      email: ['form.js-form-register input[name="email"][type="email"]'],
      password: ['form.js-form-signin input#password[name="password"][type="password"]'],
      newPassword: ['form.js-form-register input#passwordNew[name="password"][type="password"]'],
    },
  },
  {
    id: 'proton',
    label: 'Proton Mail',
    hostnames: ['proton.me', 'account.proton.me', 'mail.proton.me'],
    signupUrl: 'https://account.proton.me/start',
    loginUrl: 'https://account.proton.me/login',
    passwordChangeUrl: 'https://account.proton.me/u/0/mail/security',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input#username'],
      registrationUsername: ['input#username'],
      password: ['input#password[type="password"]'],
      newPassword: ['input#password[type="password"][autocomplete="new-password"]'],
    },
  },
  {
    id: 'wordpress',
    label: 'WordPress.com',
    hostnames: ['wordpress.com', 'public-api.wordpress.com'],
    signupUrl: 'https://wordpress.com/start/user',
    loginUrl: 'https://wordpress.com/log-in',
    signupUrls: ['https://wordpress.com/setup/onboarding/user'],
    passwordChangeUrl: 'https://wordpress.com/me/security',
    difficulty: 'easy',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      // Login IDs were audited live. Signup still stops at a staged shell, so
      // its exact username/email IDs remain conservative fallbacks.
      username: ['input#usernameOrEmail[name="usernameOrEmail"][autocomplete~="username"]'],
      registrationUsername: ['input#username[name="username"]'],
      email: ['input#email[name="email"][type="email"]'],
      password: ['input#password[name="password"][autocomplete="current-password"][type="password"]'],
    },
  },
  {
    id: 'edevlet',
    label: 'Turkey e-Devlet',
    hostnames: ['giris.turkiye.gov.tr'],
    credentialOrigin: 'https://giris.turkiye.gov.tr',
    // e-Devlet has no ordinary web sign-up. This is official information only;
    // registrationSupported=false prevents it from being classified as sign-up.
    signupUrl: 'https://www.turkiye.gov.tr/bilgilendirme?konu=sikcaSorulanlar',
    registrationInfoUrl: 'https://www.turkiye.gov.tr/bilgilendirme?konu=sikcaSorulanlar',
    loginUrl: 'https://giris.turkiye.gov.tr/Giris/gir',
    loginUrls: ['https://giris.turkiye.gov.tr/Giris/e-Devlet-Sifresi'],
    registrationSupported: false,
    studyRisk: 'high-risk-detection-only',
    credentialMode: 'password',
    multiStep: { login: true, signup: false, passwordChange: true },
    difficulty: 'hard',
    policySource: 'conservative-prototype',
    policyNote: 'Existing-account login only. The adapter detects T.C. Kimlik No and e-Devlet Şifresi, but real government credentials must never be entered during a study; CAPTCHA and alternate identity methods remain manual.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input#tridField[name="tridField"][type="number"]'],
      password: ['input#egpField[name="egpField"][type="password"]'],
    },
  },
  {
    id: 'quora',
    label: 'Quora',
    hostnames: ['quora.com', 'www.quora.com'],
    signupUrl: 'https://www.quora.com/',
    loginUrl: 'https://www.quora.com/',
    sharedAuthPage: true,
    passwordChangeUrl: 'https://www.quora.com/settings',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: ['input#email'],
      email: ['input#email'],
      password: ['input#password[type="password"]'],
    },
  },
  {
    id: 'steam',
    label: 'Steam',
    hostnames: ['steampowered.com', 'store.steampowered.com', 'steamcommunity.com'],
    signupUrl: 'https://store.steampowered.com/join/',
    loginUrl: 'https://store.steampowered.com/login/',
    passwordChangeUrl: 'https://store.steampowered.com/account/',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy; CAPTCHA/email verification likely.',
    policy: relaxed20Policy,
    fieldHints: {
      // The store header search is name="term"; these selectors are restricted
      // to the account-name and join-email fields.
      username: [
        'input[name="username"]:not([type="search"])',
        'input[name="email"][type="email"]',
      ],
      registrationUsername: ['input#accountname[name="accountname"]'],
      email: [
        'input#email[name="email"][type="email"]',
        'input#reenter_email[name="reenter_email"][type="email"]',
      ],
    },
  },
  {
    id: 'epicgames',
    label: 'Epic Games',
    hostnames: ['epicgames.com', 'www.epicgames.com', 'store.epicgames.com'],
    signupUrl: 'https://www.epicgames.com/id/register',
    loginUrl: 'https://www.epicgames.com/id/login',
    passwordChangeUrl: 'https://www.epicgames.com/account/password',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      // Epic did not render an inspectable form in the current audit. Avoid
      // its display-name/full-name controls; retain only explicit account IDs.
      username: ['input#email[name="email"][type="email"][autocomplete~="username"]'],
      registrationUsername: ['input[name="username"][autocomplete~="username"]'],
      email: ['input#email[name="email"][type="email"][autocomplete~="username"]'],
      password: ['input#password[name="password"][autocomplete="current-password"][type="password"]'],
    },
  },
  {
    id: 'asana',
    label: 'Asana',
    hostnames: ['asana.com', 'app.asana.com'],
    signupUrl: 'https://asana.com/create-account',
    loginUrl: 'https://app.asana.com/-/login',
    passwordChangeUrl: 'https://app.asana.com/-/profile_settings',
    difficulty: 'medium',
    policySource: 'conservative-prototype',
    policyNote: 'Use relaxed20Policy.',
    policy: relaxed20Policy,
    fieldHints: {
      username: [
        'input[name="e"]',
        'input#email-input',
      ],
      email: ['input#email-input'],
    },
  },
];

const DEFAULT_MULTI_STEP_BEHAVIOR: SupportedPrototypeSite['multiStep'] = {
  login: true,
  signup: true,
  passwordChange: true,
};

export const SUPPORTED_PROTOTYPE_SITES: SupportedPrototypeSite[] =
  SUPPORTED_PROTOTYPE_SITE_DEFINITIONS.map((site) => ({
    ...site,
    credentialOrigin: site.credentialOrigin ?? new URL(site.loginUrl).origin,
    credentialMode: site.credentialMode ?? 'password-or-federated',
    multiStep: site.multiStep ?? DEFAULT_MULTI_STEP_BEHAVIOR,
  }));

export function hostnameMatches(candidate: string, allowed: string): boolean {
  const host = candidate.toLowerCase().replace(/^www\./, '');
  const target = allowed.toLowerCase().replace(/^www\./, '');
  return host === target || host.endsWith(`.${target}`);
}

export function getSupportedSiteForUrl(url: string | undefined): SupportedPrototypeSite | undefined {
  if (!url) return undefined;
  let hostname = '';
  try {
    hostname = new URL(url).hostname;
  } catch {
    return undefined;
  }
  return SUPPORTED_PROTOTYPE_SITES.find((site) =>
    site.hostnames.some((allowed) => hostnameMatches(hostname, allowed)),
  );
}

export function isSupportedPrototypeUrl(url: string | undefined): boolean {
  return Boolean(getSupportedSiteForUrl(url));
}

/** Chrome match patterns for the curated study registry. */
export function supportedPrototypeMatchPatterns(): string[] {
  const hostnames = SUPPORTED_PROTOTYPE_SITES.flatMap((site) => site.hostnames)
    .map((hostname) => hostname.toLowerCase().replace(/^www\./, ''));
  return [...new Set(hostnames)]
    .sort()
    .map((hostname) => `*://*.${hostname}/*`);
}
