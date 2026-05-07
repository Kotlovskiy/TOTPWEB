import { CryptoService } from './crypto.service.js';
import { StorageService } from './storagee.service.js';
import { ApiService } from './api.service.js';

function base32Decode(base32: string): Uint8Array {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const char of base32.toUpperCase().replace(/=+$/, '')) {
        const index = alphabet.indexOf(char);
        if (index === -1) throw new Error('Некорректный Base32 символ');
        bits += index.toString(2).padStart(5, '0');
    }
    const bytes = new Uint8Array(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(bits.substring(i * 8, (i + 1) * 8), 2);
    }
    return bytes;
}

async function generateStandardTOTP(secret: string): Promise<string> {
    const keyBytes = base32Decode(secret);
    const timeStep = Math.floor(Date.now() / 30000);
    const counter = new ArrayBuffer(8);
    const view = new DataView(counter);
    view.setBigUint64(0, BigInt(timeStep), false);

    const cryptoKey = await crypto.subtle.importKey(
        'raw',
        keyBytes.buffer as ArrayBuffer,
        { name: 'HMAC', hash: { name: 'SHA-1' } },
        false,
        ['sign']
    );

    const hmac = await crypto.subtle.sign('HMAC', cryptoKey, counter);
    const hmacArray = new Uint8Array(hmac);
    const offset = hmacArray[19] & 0x0f;
    const binary =
        ((hmacArray[offset] & 0x7f) << 24) |
        (hmacArray[offset + 1] << 16) |
        (hmacArray[offset + 2] << 8) |
        hmacArray[offset + 3];
    return (binary % 1000000).toString().padStart(6, '0');
}

class TOTPLoginApp {
    private usernameInput: HTMLInputElement;
    private passwordInput: HTMLInputElement;
    private totpCodeInput: HTMLInputElement;
    private verifyBtn: HTMLButtonElement;
    private logoutBtn: HTMLButtonElement;
    private statusDiv: HTMLElement;
    private timerDisplay: HTMLElement;
    private progressFill: HTMLElement;
    private currentTotpCard: HTMLElement;
    private currentTotpCodeSpan: HTMLElement;
    private currentTotpTimerSpan: HTMLElement;
    private refreshBtn: HTMLElement;
    
    private currentSecret: string | null = null;
    private currentUsername: string | null = null;
    private timerInterval: number | null = null;
    private totpUpdateInterval: number | null = null;
    
    constructor() {
        this.usernameInput = document.getElementById('username') as HTMLInputElement;
        this.passwordInput = document.getElementById('password') as HTMLInputElement;
        this.totpCodeInput = document.getElementById('totpCode') as HTMLInputElement;
        this.verifyBtn = document.getElementById('verifyBtn') as HTMLButtonElement;
        this.logoutBtn = document.getElementById('logoutBtn') as HTMLButtonElement;
        this.statusDiv = document.getElementById('status') as HTMLElement;
        this.timerDisplay = document.getElementById('timerDisplay') as HTMLElement;
        this.progressFill = document.getElementById('progressFill') as HTMLElement;
        this.currentTotpCard = document.getElementById('currentTotpCard') as HTMLElement;
        this.currentTotpCodeSpan = document.getElementById('currentTotpCode') as HTMLElement;
        this.currentTotpTimerSpan = document.getElementById('currentTotpTimer') as HTMLElement;
        this.refreshBtn = document.getElementById('refreshTotp') as HTMLElement;
        
        this.init();
    }
    
    private init(): void {
        this.verifyBtn.addEventListener('click', () => this.handleVerify());
        this.logoutBtn.addEventListener('click', () => this.handleLogout());
        this.refreshBtn.addEventListener('click', () => this.refreshCurrentCode());
        
        this.checkSavedSession();
        this.usernameInput.addEventListener('blur', () => this.loadUserSecret());
    }
    
    private checkSavedSession(): void {
        const savedUsername = localStorage.getItem('current_username');
        if (savedUsername) {
            this.usernameInput.value = savedUsername;
            this.loadUserSecret();
        }
    }
    
    private loadUserSecret(): void {
        const username = this.usernameInput.value.trim();
        if (!username) return;
        
        const storedData = StorageService.getUserSecret(username);
        if (storedData) {
            this.currentUsername = username;
            this.currentSecret = storedData;
            this.showStatus(`Пользователь "${username}" найден. Введите пароль для расшифровки.`, 'info');
            this.promptAndDecrypt();
        } else {
            this.currentSecret = null;
            this.currentUsername = null;
            this.hideCurrentTotp();
        }
    }
    
    private async promptAndDecrypt(): Promise<void> {
        if (!this.currentSecret || !this.currentUsername) return;
        
        const password = prompt(`Введите пароль для расшифровки секрета пользователя "${this.currentUsername}":`);
        if (!password) return;
        
        try {
            const secret = await CryptoService.decrypt(this.currentSecret, password);
            this.currentSecret = secret;
            this.showStatus('Секрет расшифрован! TOTP код генерируется ниже.', 'success');
            this.startTotpGeneration();
        } catch (error) {
            this.showStatus('Неверный пароль или данные повреждены', 'error');
            this.currentSecret = null;
        }
    }
    
    private startTotpGeneration(): void {
        if (!this.currentSecret) return;

        if (this.timerInterval) clearInterval(this.timerInterval);
        if (this.totpUpdateInterval) clearInterval(this.totpUpdateInterval);

        this.timerInterval = window.setInterval(() => this.updateTimer(), 100);
        this.totpUpdateInterval = window.setInterval(() => this.generateAndDisplayCode(), 1000);

        this.generateAndDisplayCode();
        this.updateTimer();
        this.showCurrentTotpCard();
    }
    
    private async generateAndDisplayCode(): Promise<void> {
        if (!this.currentSecret) return;
        try {
            const code = await generateStandardTOTP(this.currentSecret);
            this.currentTotpCodeSpan.textContent = code;
        } catch (error) {
            this.currentTotpCodeSpan.textContent = 'ОШИБКА';
            console.error('Ошибка генерации TOTP:', error);
        }
    }
    
    private updateTimer(): void {
        const now = Date.now();
        const interval = 30000;
        const timeInInterval = now % interval;
        const secondsLeft = Math.ceil((interval - timeInInterval) / 1000);
        const progress = (timeInInterval / interval) * 100;
        
        this.timerDisplay.textContent = `${secondsLeft} сек`;
        this.progressFill.style.width = `${100 - progress}%`;
        this.currentTotpTimerSpan.textContent = `Действует: ${secondsLeft} сек`;
        
        if (secondsLeft === 30 || secondsLeft === 29) {
            this.generateAndDisplayCode();
        }
    }
    
    private refreshCurrentCode(): void {
        if (!this.currentSecret) {
            this.showStatus('Сначала введите логин и пароль', 'error');
            return;
        }
        this.generateAndDisplayCode();
        this.updateTimer();
        this.showStatus('Код обновлён', 'success');
    }
    
    private showCurrentTotpCard(): void {
        this.currentTotpCard.style.display = 'block';
    }
    
    private hideCurrentTotp(): void {
        this.currentTotpCard.style.display = 'none';
        if (this.timerInterval) clearInterval(this.timerInterval);
        if (this.totpUpdateInterval) clearInterval(this.totpUpdateInterval);
        this.timerInterval = null;
        this.totpUpdateInterval = null;
    }
    
    private async handleVerify(): Promise<void> {
        try {
            const username = this.usernameInput.value.trim();
            const password = this.passwordInput.value.trim();
            const totpCode = this.totpCodeInput.value.trim();
            
            if (!username) {
                this.showStatus('Введите логин', 'error');
                return;
            }

            if (!password) {
                this.showStatus('Введите пароль', 'error');
                return;
            }
            
            if (!totpCode || totpCode.length !== 6) {
                this.showStatus('Введите 6-значный TOTP код', 'error');
                return;
            }
            
            const storedData = StorageService.getUserSecret(username);
            if (!storedData) {
                this.showStatus('Пользователь не найден. Сначала зарегистрируйтесь.', 'error');
                return;
            }
            
            this.showStatus('Проверка на сервере...', 'info');
            
            const isValid = await ApiService.verifyTOTP(totpCode, username, password);
            
            if (isValid) {
                this.showStatus(`Добро пожаловать, ${username}! Вход выполнен успешно.`, 'success');
                localStorage.setItem('current_username', username);
                
                setTimeout(() => {
                    alert(`Вход выполнен! Добро пожаловать, ${username}!`);
                }, 500);
            } else {
                this.showStatus('Неверный TOTP код', 'error');
                this.totpCodeInput.style.borderColor = '#f44336';
            }
            
        } catch (error) {
            const err = error instanceof Error ? error : new Error(String(error));
            this.showStatus(`Ошибка: ${err.message}`, 'error');
        }
    }
    
    private handleLogout(): void {
        if (confirm('Выйти из аккаунта?')) {
            localStorage.removeItem('current_username');
            this.usernameInput.value = '';
            this.passwordInput.value = '';
            this.totpCodeInput.value = '';
            this.currentSecret = null;
            this.currentUsername = null;
            this.hideCurrentTotp();
            this.showStatus('Вы вышли из аккаунта', 'success');
        }
    }
    
    private showStatus(message: string, type: string): void {
        this.statusDiv.textContent = message;
        this.statusDiv.className = type;
        setTimeout(() => {
            if (this.statusDiv.textContent === message) {
                this.statusDiv.textContent = '';
                this.statusDiv.className = '';
            }
        }, 5000);
    }
}

new TOTPLoginApp();