package com.chem.chemistryonline.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;

@Service
public class JwtService {

    @Value("${jwt.secret}")          // lấy từ application.properties
    private String secretKey;

    @Value("${jwt.expiration}")      // 86400000 ms = 24h
    private long expiration;

    // 1. Sinh token khi đăng nhập thành công
    public String generateToken(UserDetails userDetails) {
        return Jwts.builder()
                .subject(userDetails.getUsername())           // username làm "chủ sở hữu" token
                .issuedAt(new Date())                         // thời gian tạo
                .expiration(new Date(System.currentTimeMillis() + expiration)) // hết hạn
                .signWith(getSignInKey())                     // ký bằng secret key
                .compact();
    }

    // 2. Lấy username từ token (không cần giải mã hết)
    public String extractUsername(String token) {
        return extractAllClaims(token).getSubject();
    }

    // 3. Kiểm tra token có hợp lệ không
    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        return (username.equals(userDetails.getUsername())) && !isTokenExpired(token);
    }

    // Token hết hạn chưa?
    private boolean isTokenExpired(String token) {
        return extractAllClaims(token).getExpiration().before(new Date());
    }

    // Giải mã toàn bộ thông tin trong token
    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSignInKey())   // dùng cùng secret key để mở khóa
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    // Tạo khóa bí mật từ chuỗi secret trong properties
    private SecretKey getSignInKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);   // thuật toán HS512 (rất mạnh)
    }
}