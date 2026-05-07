const STORAGE_KEY = 'totp_secrets';

interface UserSecrets {
    [username: string]: string;
}

export class StorageService {
    static saveUserSecret(username: string, encryptedData: string): void {
        const secrets = this.getAllSecrets();
        secrets[username] = encryptedData;
        localStorage.setItem(STORAGE_KEY, JSON.stringify(secrets));
    }
    
    static getUserSecret(username: string): string | null {
        const secrets = this.getAllSecrets();
        return secrets[username] || null;
    }
    
    static getAllSecrets(): UserSecrets {
        const data = localStorage.getItem(STORAGE_KEY);
        if (!data) return {};
        try {
            return JSON.parse(data);
        } catch {
            return {};
        }
    }
    
    static deleteUserSecret(username: string): void {
        const secrets = this.getAllSecrets();
        delete secrets[username];
        localStorage.setItem(STORAGE_KEY, JSON.stringify(secrets));
    }
    
    static clear(): void {
        localStorage.removeItem(STORAGE_KEY);
        localStorage.removeItem('current_username');
    }
}