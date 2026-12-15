import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'io.cipherroom.chat',
  appName: 'CipherRoom',
  webDir: 'dist',
  server: {
    androidScheme: 'https',
  },
};

export default config;
