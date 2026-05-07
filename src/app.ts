import { CryptoService } from './crypto.service.js';
import { StorageService } from './storagee.service.js';
import { ApiService } from './api.service.js';

class TOTPRegisterApp {
    private usernameInput: HTMLInputElement;
    private passwordInput: HTMLInputElement;
    private registerBtn: HTMLButtonElement;
    private statusDiv: HTMLElement;
    
    constructor() {
        this.usernameInput = document.getElementById('username') as HTMLInputElement;
        this.passwordInput = document.getElementById('password') as HTMLInputElement;
        this.registerBtn = document.getElementById('registerBtn') as HTMLButtonElement;
        this.statusDiv = document.getElementById('status') as HTMLElement;
        
        this.init();
    }
    
    private init(): void {
        this.registerBtn.addEventListener('click', () => this.handleRegister());
    }
    
    private async handleRegister(): Promise<void> {
        try {
            const username = this.usernameInput.value.trim();
            const password = this.passwordInput.value.trim();
            
            if (!username) {
                this.showStatus('Введите логин', 'error');
                return;
            }
            
            if (!password) {
                this.showStatus('Введите пароль', 'error');
                return;
            }
            
            if (password.length < 4) {
                this.showStatus('Пароль должен быть не менее 4 символов', 'error');
                return;
            }
            
            if (StorageService.getUserSecret(username)) {
                this.showStatus('Пользователь с таким логином уже существует', 'error');
                return;
            }
            
            this.showStatus('Запрос секрета с сервера...', 'info');
            
            const secret = await ApiService.fetchSecret(username);
            
            this.showStatus('Шифрование секрета...', 'info');
            
            const encrypted = await CryptoService.encrypt(secret, password);
            
            StorageService.saveUserSecret(username, encrypted);
            
            localStorage.setItem('current_username', username);
            
            this.showStatus(`Регистрация успешна. Перейдите на страницу входа.`, 'success');
            
            this.usernameInput.value = '';
            this.passwordInput.value = '';
            
            setTimeout(() => {
                if (confirm('Регистрация успешна')) {
                    window.location.href = 'login.html';
                }
            }, 1000);
            
        } catch (error) {
            const err = error instanceof Error ? error : new Error(String(error));
            this.showStatus(`Ошибка: ${err.message}`, 'error');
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

new TOTPRegisterApp();