package com.keyjolt.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Response object containing generated key information and download links
 */
public class KeyResponse {
    
    private boolean success;
    private String message;
    private String keyId;
    private List<FileInfo> files;
    private String error;
    private String fingerprint; // SSH: SHA256 fingerprint of the public key; PGP: v4 fingerprint
    private String publicKey;   // SSH-only: one-line OpenSSH public key (for copy/paste)
    
    public KeyResponse() {
        this.files = new ArrayList<>();
    }
    
    public KeyResponse(boolean success, String message) {
        this();
        this.success = success;
        this.message = message;
    }
    
    // Success response with files
    public static KeyResponse success(String message, String keyId, List<FileInfo> files) {
        KeyResponse response = new KeyResponse(true, message);
        response.setKeyId(keyId);
        response.setFiles(files);
        return response;
    }
    
    // Error response
    public static KeyResponse error(String error) {
        KeyResponse response = new KeyResponse(false, "Key generation failed");
        response.setError(error);
        return response;
    }
    
    // Getters and setters
    public boolean isSuccess() {
        return success;
    }
    
    public void setSuccess(boolean success) {
        this.success = success;
    }
    
    public String getMessage() {
        return message;
    }
    
    public void setMessage(String message) {
        this.message = message;
    }
    
    public String getKeyId() {
        return keyId;
    }
    
    public void setKeyId(String keyId) {
        this.keyId = keyId;
    }
    
    public List<FileInfo> getFiles() {
        return Collections.unmodifiableList(files);
    }
    
    public void setFiles(List<FileInfo> files) {
        if (files == null) {
            this.files = new ArrayList<>();
        } else {
            this.files = new ArrayList<>(files);
        }
    }
    
    public String getError() {
        return error;
    }
    
    public void setError(String error) {
        this.error = error;
    }
    
    public String getFingerprint() {
        return fingerprint;
    }
    
    public void setFingerprint(String fingerprint) {
        this.fingerprint = fingerprint;
    }
    
    public String getPublicKey() {
        return publicKey;
    }
    
    public void setPublicKey(String publicKey) {
        this.publicKey = publicKey;
    }
    
    /**
     * Inner class to represent file information
     */
    public static class FileInfo {
        private String filename;
        private String downloadUrl;
        private String type; // "pgp_public", "pgp_private", "ssh_public", "ssh_private"
        private long size;
        
        public FileInfo() {}
        
        public FileInfo(String filename, String downloadUrl, String type, long size) {
            this.filename = filename;
            this.downloadUrl = downloadUrl;
            this.type = type;
            this.size = size;
        }
        
        // Getters and setters
        public String getFilename() {
            return filename;
        }
        
        public void setFilename(String filename) {
            this.filename = filename;
        }
        
        public String getDownloadUrl() {
            return downloadUrl;
        }
        
        public void setDownloadUrl(String downloadUrl) {
            this.downloadUrl = downloadUrl;
        }
        
        public String getType() {
            return type;
        }
        
        public void setType(String type) {
            this.type = type;
        }
        
        public long getSize() {
            return size;
        }
        
        public void setSize(long size) {
            this.size = size;
        }
    }
}
