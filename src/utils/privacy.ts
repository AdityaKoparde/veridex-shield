export const PRIVACY_ROUTE_PATH = '/privacy';

export function isPrivacyPath(pathname: string): boolean {
  const normalized = (pathname || '/').replace(/\/+$/, '') || '/';
  return normalized.toLowerCase() === PRIVACY_ROUTE_PATH;
}

export const PRIVACY_CONTACT_EMAIL = 'preetamsk17@gmail.com';

export function buildDataDeletionMailto(userEmail?: string | null): string {
  const subject = encodeURIComponent('Veridex Shield Data Deletion Request');
  const accountLine = userEmail ? `Account Email: ${userEmail}\n` : 'Account Email: (please enter your signed-in Google email or review name)\n';
  const body = encodeURIComponent(
    `Hello Veridex Shield Team,\n\nI would like to request deletion of my Veridex Shield data.\n${accountLine}Data to remove (Account & Synced Scan History / Community Review): \n\nThank you.`
  );
  return `mailto:${PRIVACY_CONTACT_EMAIL}?subject=${subject}&body=${body}`;
}
