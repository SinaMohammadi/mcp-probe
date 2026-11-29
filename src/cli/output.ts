export class ProgressSpinner {
  private readonly frames = ['-', '\\', '|', '/'];
  private timer: ReturnType<typeof setInterval> | null = null;
  private frameIndex = 0;
  private text = '';
  private readonly enabled: boolean;

  constructor(enabled: boolean) {
    this.enabled = enabled && Boolean(process.stderr.isTTY);
  }

  public start(text: string): void {
    this.text = text;
    if (!this.enabled) return;
    this.stop();
    this.frameIndex = 0;
    this.render();
    this.timer = setInterval(() => {
      this.frameIndex = (this.frameIndex + 1) % this.frames.length;
      this.render();
    }, 90);
    this.timer.unref?.();
  }

  public update(text: string): void {
    this.text = text;
    if (this.enabled && this.timer) {
      this.render();
    }
  }

  public stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
      if (this.enabled) {
        process.stderr.write('\r\x1b[2K');
      }
    }
  }

  private render(): void {
    const frame = this.frames[this.frameIndex] ?? '-';
    process.stderr.write(`\r\x1b[2K${frame} ${this.text}`);
  }
}

export const writeStdout = (text: string): void => {
  process.stdout.write(text.endsWith('\n') ? text : `${text}\n`);
};

export const writeStderr = (text: string): void => {
  process.stderr.write(text.endsWith('\n') ? text : `${text}\n`);
};
