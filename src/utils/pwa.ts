export type InstallPlatform = 'ios' | 'android' | 'desktop';

export interface InstallGuideContent {
  title: string;
  subtitle: string;
  steps: string[];
  note: string;
}

export function detectInstallPlatform(userAgent: string, maxTouchPoints = 0): InstallPlatform {
  const ua = userAgent.toLowerCase();
  if (/iphone|ipad|ipod/.test(ua) || (/macintosh/.test(ua) && maxTouchPoints > 1)) {
    return 'ios';
  }
  if (/android/.test(ua)) {
    return 'android';
  }
  return 'desktop';
}

export function isStandaloneDisplayMode(
  matchMediaStandalone: boolean,
  navigatorStandalone?: boolean
): boolean {
  return Boolean(matchMediaStandalone || navigatorStandalone === true);
}

export function getInstallInstructions(platform: InstallPlatform): InstallGuideContent {
  if (platform === 'ios') {
    return {
      title: 'Install Veridex Shield on iPhone or iPad',
      subtitle: 'Add Veridex Shield to your Home Screen for quick, full-screen access anytime.',
      steps: [
        'Open this page in Safari if you are inside another app.',
        'Tap the Share button (the square with an arrow pointing up).',
        'Scroll down and tap "Add to Home Screen", then tap Add.',
      ],
      note: 'Your saved history stays on your device, and offline checks keep working without internet.',
    };
  }

  if (platform === 'android') {
    return {
      title: 'Install Veridex Shield on Android',
      subtitle: 'Keep Veridex Shield one tap away from your home screen or app drawer.',
      steps: [
        'Tap the browser menu button (three dots in the top-right corner of Chrome).',
        'Tap "Install app" or "Add to Home screen".',
        'Confirm by tapping Install.',
      ],
      note: 'Once installed, Veridex Shield opens in its own app window with offline scan support.',
    };
  }

  return {
    title: 'Install Veridex Shield on this device',
    subtitle: 'Run Veridex Shield in its own dedicated window instead of a browser tab.',
    steps: [
      'Look for the Install icon in the right side of your browser address bar, or open your browser menu.',
      'Choose "Install Veridex Shield" (or "Add to Dock" in Safari on Mac).',
      'If you are viewing inside an embedded preview frame, open the app directly in its own browser tab first.',
    ],
    note: 'Offline scam checks and your safety tools remain available even if your connection drops.',
  };
}
