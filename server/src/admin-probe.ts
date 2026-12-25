/** Common admin, login and back-office paths. GET only; no credentials are sent in this stage. */
export const ADMIN_PATHS: string[] = [
  "/admin", "/admin/", "/admin/login", "/admin/index.html", "/administrator", "/administrator/index.php",
  "/admin.php", "/adminpanel", "/admin-panel", "/admin_panel", "/admincp", "/admin_area", "/admin1",
  "/admin2", "/backend", "/backoffice", "/back-office", "/dashboard", "/dashboard/login", "/manage",
  "/manager", "/management", "/panel", "/control", "/controlpanel", "/cpanel", "/wp-admin", "/wp-login.php",
  "/user/login", "/users/sign_in", "/console", "/admin/console", "/moderator", "/root", "/sysadmin",
  "/system", "/siteadmin", "/site-admin", "/adm", "/webadmin", "/web-admin", "/admin/dashboard",
  "/admin/users", "/api/admin", "/api/admin/users", "/api/admin/login", "/api/login", "/api/auth/login",
  "/api/v1/admin", "/api/v1/login", "/api/session", "/auth/login", "/auth/admin", "/login", "/signin",
  "/sign-in", "/user/signin", "/account/login", "/accounts/login", "/portal", "/portal/admin", "/staff",
  "/staff/login", "/employee", "/employees", "/members/admin", "/manage/login", "/phpmyadmin",
  "/phpMyAdmin/", "/pma", "/myadmin", "/db", "/dbadmin", "/adminer.php", "/adminer", "/grafana",
  "/grafana/login", "/kibana", "/jenkins", "/jenkins/login", "/solr/admin", "/manager/html",
  "/tomcat/manager", "/web-console", "/jmx-console", "/server-status", "/server-info", "/actuator",
  "/actuator/env", "/env", "/config", "/settings", "/setup", "/install", "/install.php", "/setup.php",
  "/backup", "/old-admin", "/_admin", "/_admin/", "/private", "/secure", "/secured", "/restricted",
  "/internal", "/intranet", "/ops", "/operator", "/support", "/helpdesk", "/tools", "/debug",
  "/graphql", "/api/users", "/api/config", "/api/settings",
];

export interface AdminHit { kind: "login-form" | "open-admin"; detail: string }

/**
 * Classify one response. A login form is a lead for stage 1. Open admin content is a finding.
 * A catch-all app that returns the same page for every path is ignored.
 */
export function classifyAdminResponse(
  r: { status: number; text: string; headers: Headers },
  rootBody: string | null,
): AdminHit | null {
  if (r.status !== 200) return null;
  if (rootBody !== null && r.text === rootBody) return null;
  const type = r.headers.get("content-type") ?? "";
  if (/json/i.test(type)) {
    if (/"role"\s*:\s*"admin"|"is_?admin"\s*:\s*true/i.test(r.text) || (/"email"/i.test(r.text) && /"role"/i.test(r.text))) {
      return { kind: "open-admin", detail: "JSON response with user/role records" };
    }
    return null;
  }
  if (/type\s*=\s*["']password["']/i.test(r.text)) return { kind: "login-form", detail: "login form with a password field" };
  const markers = (r.text.match(/admin|dashboard|logout|control panel|user management/gi) ?? []).length;
  if (markers >= 3) return { kind: "open-admin", detail: `admin page markers (${markers}) without a login` };
  return null;
}
