package com.gm.logintir.repository;

import com.gm.logintir.model.AppUser;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AppUserRepository extends JpaRepository<AppUser, UUID>{
    AppUser findByIssuerAndSubject(String issuer, String subject);

    @Modifying
    @Query(value = """
            INSERT INTO app_users (id, issuer, subject, email)
            VALUES (:id, :issuer, :subject, :email)
            ON CONFLICT (issuer, subject) DO UPDATE SET email = excluded.email
            WHERE app_users.email IS DISTINCT FROM excluded.email
            """, nativeQuery = true)
    void upsert(@Param("id") UUID id, @Param("issuer") String issuer,
                @Param("subject") String subject, @Param("email") String email);
}
