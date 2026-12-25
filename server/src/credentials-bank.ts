/**
 * Default and weak credentials for the login stage. Every account name receives at most
 * MAX_ATTEMPTS_PER_ACCOUNT passwords, so the stage cannot drive one account into lockout.
 * Passwords are spread across accounts by rotation, so the first few accounts already cover
 * the most common defaults.
 */
export const MAX_ATTEMPTS_PER_ACCOUNT = 3;

const ACCOUNTS = [
  "admin", "administrator", "root", "sysadmin", "superuser", "su", "test", "tester", "user", "users",
  "demo", "guest", "support", "operator", "manager", "staff", "moderator", "owner", "backup", "service",
  "dev", "developer", "api", "system", "webmaster", "info", "contact", "sales", "hr", "finance",
  "editor", "author", "member", "customer", "student", "teacher", "admin1", "admin2", "ops",
];

// Most common defaults first: "admin" gets admin, admin123, password.
const PASSWORDS = [
  "admin", "admin123", "password", "123456", "changeme", "12345678", "qwerty", "letmein", "welcome",
  "default", "test", "guest", "pass", "root", "secret", "1234", "password123", "administrator",
  "Welcome1", "admin@123", "P@ssw0rd", "master", "toor", "111111", "abc123", "iloveyou", "passw0rd",
  "0000", "default123", "system",
];

/** Account names that include the target's own host, e.g. admin@<host>. */
export function credentialPlan(host: string): Array<{ username: string; password: string }> {
  const accounts = [...ACCOUNTS, `admin@${host}`, `info@${host}`, `support@${host}`];
  const plan: Array<{ username: string; password: string }> = [];
  accounts.forEach((username, i) => {
    for (let k = 0; k < MAX_ATTEMPTS_PER_ACCOUNT; k++) {
      plan.push({ username, password: PASSWORDS[(i * MAX_ATTEMPTS_PER_ACCOUNT + k) % PASSWORDS.length] });
    }
  });
  return plan;
}
