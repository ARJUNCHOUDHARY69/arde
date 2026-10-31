package org.arde.keycloak.model;

import java.util.Date;

/**
 * Model representing a row from the ardesecurity.users table.
 */
public class ArdeUser {
    private int empNumber;
    private String email;
    private String password;
    private boolean active;
    private boolean lockedOut;
    private Integer dcode;
    private String username;
    private Date creationDate;
    private Date lastLoginDate;
    private int failedPasswordAttemptCount;
    private String applicationName;
    private String comments;
    private String passwordQuestion;
    private String passwordAnswer;
    private boolean approved;

    public ArdeUser() {}

    public ArdeUser(int empNumber, String email, String password, boolean active,
                    boolean lockedOut, Integer dcode, String username,
                    Date creationDate, Date lastLoginDate, int failedPasswordAttemptCount) {
        this(empNumber, email, password, active, lockedOut, dcode, username, creationDate, lastLoginDate, failedPasswordAttemptCount, null, null, null, null, true);
    }

    public ArdeUser(int empNumber, String email, String password, boolean active,
                    boolean lockedOut, Integer dcode, String username,
                    Date creationDate, Date lastLoginDate, int failedPasswordAttemptCount,
                    String applicationName, String comments) {
        this(empNumber, email, password, active, lockedOut, dcode, username, creationDate, lastLoginDate, failedPasswordAttemptCount, applicationName, comments, null, null, true);
    }

    public ArdeUser(int empNumber, String email, String password, boolean active,
                    boolean lockedOut, Integer dcode, String username,
                    Date creationDate, Date lastLoginDate, int failedPasswordAttemptCount,
                    String applicationName, String comments,
                    String passwordQuestion, String passwordAnswer, boolean approved) {
        this.empNumber = empNumber;
        this.email = email;
        this.password = password;
        this.active = active;
        this.lockedOut = lockedOut;
        this.dcode = dcode;
        this.username = username;
        this.creationDate = creationDate;
        this.lastLoginDate = lastLoginDate;
        this.failedPasswordAttemptCount = failedPasswordAttemptCount;
        this.applicationName = applicationName;
        this.comments = comments;
        this.passwordQuestion = passwordQuestion;
        this.passwordAnswer = passwordAnswer;
        this.approved = approved;
    }

    public int getEmpNumber() {
        return empNumber;
    }

    public void setEmpNumber(int empNumber) {
        this.empNumber = empNumber;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public boolean isActive() {
        return active;
    }

    public void setActive(boolean active) {
        this.active = active;
    }

    public boolean isLockedOut() {
        return lockedOut;
    }

    public void setLockedOut(boolean lockedOut) {
        this.lockedOut = lockedOut;
    }

    public Integer getDcode() {
        return dcode;
    }

    public void setDcode(Integer dcode) {
        this.dcode = dcode;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public Date getCreationDate() {
        return creationDate;
    }

    public void setCreationDate(Date creationDate) {
        this.creationDate = creationDate;
    }

    public Date getLastLoginDate() {
        return lastLoginDate;
    }

    public void setLastLoginDate(Date lastLoginDate) {
        this.lastLoginDate = lastLoginDate;
    }

    public int getFailedPasswordAttemptCount() {
        return failedPasswordAttemptCount;
    }

    public void setFailedPasswordAttemptCount(int failedPasswordAttemptCount) {
        this.failedPasswordAttemptCount = failedPasswordAttemptCount;
    }

    public String getApplicationName() {
        return applicationName;
    }

    public void setApplicationName(String applicationName) {
        this.applicationName = applicationName;
    }

    public String getComments() {
        return comments;
    }

    public void setComments(String comments) {
        this.comments = comments;
    }

    public String getPasswordQuestion() {
        return passwordQuestion;
    }

    public void setPasswordQuestion(String passwordQuestion) {
        this.passwordQuestion = passwordQuestion;
    }

    public String getPasswordAnswer() {
        return passwordAnswer;
    }

    public void setPasswordAnswer(String passwordAnswer) {
        this.passwordAnswer = passwordAnswer;
    }

    public boolean isApproved() {
        return approved;
    }

    public void setApproved(boolean approved) {
        this.approved = approved;
    }

    @Override
    public String toString() {
        return "ArdeUser{" +
                "empNumber=" + empNumber +
                ", email='" + email + '\'' +
                ", active=" + active +
                ", lockedOut=" + lockedOut +
                ", dcode=" + dcode +
                '}';
    }
}
