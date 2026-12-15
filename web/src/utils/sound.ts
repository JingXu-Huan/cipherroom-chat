const SOUND_PREF_KEY = 'cipherroom_sound_enabled';

function readInitialEnabled(): boolean {
  try {
    const raw = window.localStorage.getItem(SOUND_PREF_KEY);
    return raw === null ? true : raw === '1';
  } catch {
    return true;
  }
}

class SoundEffects {
  private ctx: AudioContext | null = null;
  private enabled = readInitialEnabled();
  private lastReceiveAt = 0;

  isEnabled(): boolean {
    return this.enabled;
  }

  setEnabled(next: boolean): void {
    this.enabled = next;
    try {
      window.localStorage.setItem(SOUND_PREF_KEY, next ? '1' : '0');
    } catch {
      // ignore storage errors
    }
    if (next) {
      this.playNotify();
    }
  }

  private getContext(): AudioContext | null {
    if (!this.enabled || typeof window === 'undefined') return null;
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext })
        .webkitAudioContext;
    if (!AudioCtx) return null;

    if (!this.ctx) {
      try {
        this.ctx = new AudioCtx();
      } catch {
        return null;
      }
    }
    if (this.ctx.state === 'suspended') {
      void this.ctx.resume().catch(() => {
        // Autoplay policy may block until next user gesture
      });
    }
    return this.ctx;
  }

  private playTone(
    freqStart: number,
    freqEnd: number,
    durationSec: number,
    volume: number,
    type: OscillatorType = 'sine',
    delaySec = 0
  ): void {
    const ctx = this.getContext();
    if (!ctx) return;

    try {
      const now = ctx.currentTime + delaySec;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();

      osc.type = type;
      osc.frequency.setValueAtTime(freqStart, now);
      if (freqEnd !== freqStart) {
        osc.frequency.exponentialRampToValueAtTime(
          Math.max(40, freqEnd),
          now + durationSec
        );
      }

      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.linearRampToValueAtTime(volume, now + Math.min(0.012, durationSec * 0.25));
      gain.gain.exponentialRampToValueAtTime(0.0001, now + durationSec);

      osc.connect(gain);
      gain.connect(ctx.destination);

      osc.start(now);
      osc.stop(now + durationSec + 0.01);
    } catch {
      // Ignore audio scheduling errors
    }
  }

  /** Crisp upward bubble pop when sending a message */
  playSend(): void {
    this.playTone(540, 820, 0.075, 0.065, 'sine', 0);
  }

  /** Gentle two-note chime when receiving an incoming message */
  playReceive(): void {
    const now = Date.now();
    if (now - this.lastReceiveAt < 180) return;
    this.lastReceiveAt = now;

    this.playTone(659.25, 659.25, 0.085, 0.065, 'sine', 0);
    this.playTone(880, 880, 0.14, 0.075, 'sine', 0.075);
  }

  /** Soft descending sweep when a message is recalled */
  playRecall(): void {
    this.playTone(520, 310, 0.11, 0.055, 'triangle', 0);
  }

  /** Subtle notification chime for friend requests / system events */
  playNotify(): void {
    this.playTone(587.33, 587.33, 0.08, 0.055, 'sine', 0);
    this.playTone(783.99, 783.99, 0.12, 0.065, 'sine', 0.07);
  }

  /** Ultra-subtle tactile tap for emoji / UI interactions */
  playClick(): void {
    this.playTone(720, 620, 0.032, 0.025, 'sine', 0);
  }
}

export const sound = new SoundEffects();
