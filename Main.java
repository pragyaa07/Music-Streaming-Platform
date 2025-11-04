import java.sql.*;
import java.util.*;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;


public class Main2 {
   static String url = "jdbc:mysql://localhost:3306/music_streaming?useSSL=false&allowPublicKeyRetrieval=true";
   static String user = "root";
   static String pass = "aygarp";
   static Scanner sc = new Scanner(System.in);
   static Connection conn = null;
   static int loggedInUserId = -1;
   static boolean isPaused = false;
   static boolean isStopped = false;




   public static void main(String[] args) {
       try {
           Class.forName("com.mysql.cj.jdbc.Driver");
           conn = DriverManager.getConnection(url, user, pass);
           System.out.println("✅ Connected to MySQL successfully!\n");


           while (true) {
               System.out.println("---- Welcome to Music Streaming App ----");
               System.out.println("1) Sign Up");
               System.out.println("2) Login");
               System.out.println("3) Exit");
               System.out.print("Enter choice: ");
               int ch = sc.nextInt();
               sc.nextLine();


               switch (ch) {
                   case 1 -> signup();
                   case 2 -> {
                       if (login()) afterLoginMenu();
                   }
                   case 3 -> {
                       System.out.println("Goodbye!");
                       conn.close();
                       return;
                   }
                   default -> System.out.println("Invalid choice! Try again.");
               }
           }
       } catch (Exception e) {
           System.out.println("❌ Connection failed: " + e.getMessage());
       }
   }


   // ----------------------- SIGNUP -----------------------
   static void signup() {
       try {
           String name, email, phone, password;


           // ---- NAME VALIDATION ----
           while (true) {
               System.out.print("Enter name: ");
               name = sc.nextLine().trim();
               if (name.isEmpty()) {
                   System.out.println("❌ Name cannot be empty.\n");
               } else if (!name.matches("^[A-Za-z ]{2,50}$")) {
                   System.out.println("❌ Name should only contain alphabets and spaces (2–50 characters).\n");
               } else break;
           }


           // ---- EMAIL VALIDATION ----
           while (true) {
               System.out.print("Enter email: ");
               email = sc.nextLine().trim();
               if (email.isEmpty()) {
                   System.out.println("❌ Email cannot be empty.\n");
               } else if (!isValidEmail(email)) {
                   System.out.println("❌ Invalid email format. Example: user@example.com\n");
               } else {
                   // Check if email already exists
                   String checkQuery = "SELECT COUNT(*) FROM User WHERE Email = ?";
                   try (PreparedStatement ps = conn.prepareStatement(checkQuery)) {
                       ps.setString(1, email);
                       ResultSet rs = ps.executeQuery();
                       rs.next();
                       if (rs.getInt(1) > 0) {
                           System.out.println("❌ Email already registered. Please log in or use another email.\n");
                           continue;
                       }
                   }
                   break;
               }
           }


           // ---- PHONE VALIDATION ----
           while (true) {
               System.out.print("Enter phone number: ");
               phone = sc.nextLine().trim();
               if (phone.isEmpty()) {
                   System.out.println("❌ Phone number cannot be empty.\n");
               } else if (!isValidPhone(phone)) {
                   System.out.println("❌ Invalid phone number. Must be 10 digits starting with 6–9.\n");
               } else break;
           }


           // ---- PASSWORD VALIDATION ----
           while (true) {
               System.out.print("Enter password: ");
               password = sc.nextLine().trim();
               if (password.isEmpty()) {
                   System.out.println("❌ Password cannot be empty.\n");
               } else if (!isStrongPassword(password)) {
                   System.out.println("""
                   ❌ Weak password.
                   Password must include:
                   - At least 8 characters
                   - One uppercase letter (A–Z)
                   - One lowercase letter (a–z)
                   - One digit (0–9)
                   - One special character (!@#$%^&*)
                   """);
               } else break;
           }


           // ---- INSERT INTO DATABASE ----
           byte[] salt = generateSalt();
           byte[] hashedPassword = hashPassword(password.toCharArray(), salt);


           String query = "INSERT INTO User (Name, Email, Phone, RegistrationDate, PasswordHash, Salt) VALUES (?, ?, ?, CURDATE(), ?, ?)";
           try (PreparedStatement stmt = conn.prepareStatement(query)) {
               stmt.setString(1, name);
               stmt.setString(2, email);
               stmt.setString(3, phone);
               stmt.setBytes(4, hashedPassword);
               stmt.setBytes(5, salt);
               stmt.executeUpdate();
               System.out.println("\n✅ User registered successfully!\n");
           }
       } catch (SQLIntegrityConstraintViolationException e) {
           System.out.println("❌ Email already exists! Try logging in.\n");
       } catch (Exception e) {
           System.out.println("❌ Signup failed: " + e.getMessage());
       }
   }
   static boolean isValidEmail(String email) {
       // Basic RFC 5322-style email check
       return email.matches("^[\\w._%+-]+@[\\w.-]+\\.[A-Za-z]{2,}$");
   }


   static boolean isValidPhone(String phone) {
       // Indian-style 10-digit number, starting 6–9
       return phone.matches("^[6-9]\\d{9}$");
   }


   static boolean isStrongPassword(String password) {
       return password.length() >= 8 &&
               password.matches(".*[A-Z].*") &&
               password.matches(".*[a-z].*") &&
               password.matches(".*\\d.*") &&
               password.matches(".*[!@#$%^&*].*");
   }




   // ----------------------- LOGIN -----------------------
   static boolean login() {
       try {
           System.out.print("Enter email: ");
           String email = sc.nextLine();
           System.out.print("Enter password: ");
           String password = sc.nextLine();


           String query = "SELECT UserID, PasswordHash, Salt FROM User WHERE Email = ?";
           try (PreparedStatement stmt = conn.prepareStatement(query)) {
               stmt.setString(1, email);
               ResultSet rs = stmt.executeQuery();


               if (rs.next()) {
                   int userId = rs.getInt("UserID");
                   byte[] storedHash = rs.getBytes("PasswordHash");
                   byte[] storedSalt = rs.getBytes("Salt");


                   byte[] enteredHash = hashPassword(password.toCharArray(), storedSalt);
                   if (Arrays.equals(storedHash, enteredHash)) {
                       loggedInUserId = userId;
                       System.out.println("✅ Login successful!\n");
                       return true;
                   } else System.out.println("❌ Incorrect password.\n");
               } else System.out.println("❌ No account found with that email.\n");
           }
       } catch (Exception e) {
           System.out.println("❌ Login failed: " + e.getMessage());
       }
       return false;
   }


   // ----------------------- PASSWORD HASHING -----------------------
   static byte[] generateSalt() {
       SecureRandom random = new SecureRandom();
       byte[] salt = new byte[16];
       random.nextBytes(salt);
       return salt;
   }


   static byte[] hashPassword(final char[] password, final byte[] salt) throws Exception {
       int iterations = 200000;
       int keyLength = 256;
       KeySpec spec = new PBEKeySpec(password, salt, iterations, keyLength);
       SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
       return skf.generateSecret(spec).getEncoded();
   }


   // ----------------------- AFTER LOGIN MENU -----------------------
   static void afterLoginMenu() throws SQLException {
       while (true) {
           System.out.println("--- MAIN MENU ---");
           System.out.println("1) Account Details");
           System.out.println("2) Play a Song");
           System.out.println("3) Playlist Menu");
           System.out.println("4) Premium Plan");
           System.out.println("5) Give Review");
           System.out.println("6) Logout");
           System.out.print("Enter choice: ");
           int x = sc.nextInt();
           sc.nextLine();


           switch (x) {
               case 1 -> accountMenu();
               case 2 -> playMenu();
               case 3 -> playlistMenu();
               case 4 -> subscription();
               case 5 -> giveReview();
               case 6 -> {
                   loggedInUserId = -1;
                   System.out.println("Logged out successfully!\n");
                   return;
               }
               default -> System.out.println("Invalid choice!");
           }
       }
   }


   static void accountMenu() throws SQLException {
       while (true) {
           System.out.println("\n--- ACCOUNT MENU ---");
           System.out.println("1) View Account Details");
           System.out.println("2) Update Account Details");
           System.out.println("3) Delete Account");
           System.out.println("4) Back");
           System.out.print("Enter choice: ");
           int choice = sc.nextInt();
           sc.nextLine();


           switch (choice) {
               case 1 -> viewAccountDetails();
               case 2 -> updateAccountDetails();
               case 3 -> deleteAccount();
               case 4 -> { return; }
               default -> System.out.println("❌ Invalid choice! Try again.");
           }
       }
   }


   static void viewAccountDetails() throws SQLException {
       // 1️⃣ Show user basic details
       String userQuery = "SELECT Name, Email, Phone, RegistrationDate FROM User WHERE UserID = ?";
       try (PreparedStatement stmt = conn.prepareStatement(userQuery)) {
           stmt.setInt(1, loggedInUserId);
           ResultSet rs = stmt.executeQuery();


           if (rs.next()) {
               System.out.println("\n--- YOUR ACCOUNT DETAILS ---");
               System.out.println("👤 Name: " + rs.getString("Name"));
               System.out.println("📧 Email: " + rs.getString("Email"));
               System.out.println("📱 Phone: " + rs.getString("Phone"));
               System.out.println("🗓️ Registered on: " + rs.getDate("RegistrationDate"));
           } else {
               System.out.println("❌ Account not found!");
               return;
           }
       }


       // 2️⃣ Show user’s active subscription plan (if any)
       String subQuery = """
       SELECT sp.PlanType, sp.MonthlyPrice, us.StartDate, us.EndDate, us.PaymentStatus
       FROM User_Subscription us
       JOIN Subscription_Plan sp ON us.PlanID = sp.PlanID
       WHERE us.UserID = ?
       ORDER BY us.StartDate DESC
       LIMIT 1
       """;


       try (PreparedStatement stmt = conn.prepareStatement(subQuery)) {
           stmt.setInt(1, loggedInUserId);
           ResultSet rs = stmt.executeQuery();


           System.out.println("\n--- SUBSCRIPTION DETAILS ---");
           if (rs.next()) {
               System.out.println("💽 Plan: " + rs.getString("PlanType"));
               System.out.println("💰 Price: ₹" + rs.getDouble("MonthlyPrice") + " per month");
               System.out.println("📅 Started on: " + rs.getDate("StartDate"));
               if (rs.getDate("EndDate") != null)
                   System.out.println("⏹️ Ended on: " + rs.getDate("EndDate"));
               else
                   System.out.println("✅ Status: Active");
               System.out.println("💳 Payment Status: " + rs.getString("PaymentStatus"));
           } else {
               System.out.println("ℹ️ No active or past subscriptions found.");
           }
       }
   }




   static void updateAccountDetails() throws SQLException {
       System.out.print("Enter your new name (leave blank to keep unchanged): ");
       String newName = sc.nextLine().trim();


       System.out.print("Enter your new phone number (leave blank to keep unchanged): ");
       String newPhone = sc.nextLine().trim();


       if (newName.isEmpty() && newPhone.isEmpty()) {
           System.out.println(" No changes entered. Account not updated.");
           return;
       }


       // Build dynamic SQL query
       StringBuilder query = new StringBuilder("UPDATE User SET ");
       List<Object> params = new ArrayList<>();


       if (!newName.isEmpty()) {
           query.append("Name = ?");
           params.add(newName);
       }


       if (!newPhone.isEmpty()) {
           if (!params.isEmpty()) query.append(", ");
           query.append("PhoneNumber = ?");
           params.add(newPhone);
       }


       query.append(" WHERE UserID = ?");
       params.add(loggedInUserId);


       try (PreparedStatement stmt = conn.prepareStatement(query.toString())) {
           for (int i = 0; i < params.size(); i++) {
               stmt.setObject(i + 1, params.get(i));
           }


           int rows = stmt.executeUpdate();
           if (rows > 0) {
               System.out.println("✅ Account details updated successfully!");
           } else {
               System.out.println("❌ Update failed. Account not found.");
           }
       }
   }




   static void deleteAccount() throws SQLException {
       System.out.print("Are you sure you want to delete your account permanently? (y/n): ");
       String confirm = sc.nextLine().trim().toLowerCase();


       if (!confirm.equals("y")) {
           System.out.println("❌ Deletion cancelled.");
           return;
       }


       String deleteQuery = "DELETE FROM User WHERE UserID = ?";
       try (PreparedStatement stmt = conn.prepareStatement(deleteQuery)) {
           stmt.setInt(1, loggedInUserId);
           int rows = stmt.executeUpdate();


           if (rows > 0) {
               System.out.println("✅ Your account has been permanently deleted.");
               loggedInUserId = -1; // log user out
           } else {
               System.out.println("❌ Account not found or already deleted.");
           }
       }
   }






   // ----------------------- PLAY MENU -----------------------
   static void playMenu() throws SQLException {
       System.out.println("--- PLAY MENU ---");
       System.out.println("1) Search by Song Name");
       System.out.println("2) Search by Artist");
       System.out.println("3) Search by Genre");
       System.out.println("4) Check average Rating of a Song");
       System.out.println("5) Back");
       System.out.print("Enter choice: ");
       int x = sc.nextInt();
       sc.nextLine();


       switch (x) {
           case 1 -> searchSongByName();
           case 2 -> searchByArtist();
           case 3 -> searchByGenre();
           case 4 -> checkAverageRating();
           case 5 -> { return; }
           default -> System.out.println("Invalid option!");
       }
   }
   //Method to helpsearching
   // Helper to measure similarity between two strings
   public static int levenshteinDistance(String s1, String s2) {
       int[][] dp = new int[s1.length() + 1][s2.length() + 1];
       for (int i = 0; i <= s1.length(); i++) dp[i][0] = i;
       for (int j = 0; j <= s2.length(); j++) dp[0][j] = j;


       for (int i = 1; i <= s1.length(); i++) {
           for (int j = 1; j <= s2.length(); j++) {
               int cost = (Character.toLowerCase(s1.charAt(i - 1)) ==
                       Character.toLowerCase(s2.charAt(j - 1))) ? 0 : 1;
               dp[i][j] = Math.min(Math.min(
                               dp[i - 1][j] + 1,        // deletion
                               dp[i][j - 1] + 1),       // insertion
                       dp[i - 1][j - 1] + cost  // substitution
               );
           }
       }
       return dp[s1.length()][s2.length()];
   }


   // ----------------------- SEARCH SONG METHODS -----------------------


   static void searchSongByName() throws SQLException {
       System.out.print("Enter song name: ");
       String inputTitle = sc.nextLine().trim();


       String query = """
      SELECT s.SongID, s.Title AS SongTitle, s.Duration,
             ar.Name AS ArtistName, al.Title AS AlbumTitle, g.GenreName
      FROM Song s
      JOIN Album al ON s.AlbumID = al.AlbumID
      JOIN Artist ar ON al.ArtistID = ar.ArtistID
      JOIN Genre g ON s.GenreID = g.GenreID
   """;


       try (PreparedStatement stmt = conn.prepareStatement(query);
            ResultSet rs = stmt.executeQuery()) {


           String bestTitle = null, artist = null, album = null, genre = null, duration = null;
           int bestDistance = Integer.MAX_VALUE;
           boolean exactFound = false;


           while (rs.next()) {
               String songTitle = rs.getString("SongTitle");
               if (songTitle.equalsIgnoreCase(inputTitle)) {
                   playbackController(songTitle,
                           rs.getString("ArtistName"),
                           rs.getString("AlbumTitle"),
                           rs.getString("GenreName"),
                           rs.getString("Duration"));
                   exactFound = true;
                   break;
               }


               int distance = levenshteinDistance(inputTitle, songTitle);
               if (distance < bestDistance) {
                   bestDistance = distance;
                   bestTitle = songTitle;
                   artist = rs.getString("ArtistName");
                   album = rs.getString("AlbumTitle");
                   genre = rs.getString("GenreName");
                   duration = rs.getString("Duration");
               }
           }


           if (!exactFound) {
               if (bestTitle != null && bestDistance <= 10) {
                   System.out.println("❗ No exact match found. Did you mean: " + bestTitle + "?");
                   playbackController(bestTitle, artist, album, genre, duration);
               } else {
                   System.out.println("⚠️ No similar song found. Playing a random song instead...");
                   playRandomSong(conn);
               }
           }
       }
   }




   static void searchByArtist() throws SQLException {
       System.out.print("Enter artist name: ");
       String inputArtist = sc.nextLine().trim();


       String query = """
      SELECT s.Title AS SongTitle, ar.Name AS ArtistName, al.Title AS AlbumTitle,
             g.GenreName, s.Duration
      FROM Song s
      JOIN Album al ON s.AlbumID = al.AlbumID
      JOIN Artist ar ON al.ArtistID = ar.ArtistID
      JOIN Genre g ON s.GenreID = g.GenreID
   """;


       try (PreparedStatement stmt = conn.prepareStatement(query);
            ResultSet rs = stmt.executeQuery()) {


           String bestArtist = null, song = null, album = null, genre = null, duration = null;
           int bestDistance = Integer.MAX_VALUE;
           boolean exactFound = false;


           while (rs.next()) {
               String artistName = rs.getString("ArtistName");
               if (artistName.equalsIgnoreCase(inputArtist)) {
                   playbackController(rs.getString("SongTitle"),
                           artistName,
                           rs.getString("AlbumTitle"),
                           rs.getString("GenreName"),
                           rs.getString("Duration"));
                   exactFound = true;
                   break;
               }


               int distance = levenshteinDistance(inputArtist, artistName);
               if (distance < bestDistance) {
                   bestDistance = distance;
                   bestArtist = artistName;
                   song = rs.getString("SongTitle");
                   album = rs.getString("AlbumTitle");
                   genre = rs.getString("GenreName");
                   duration = rs.getString("Duration");
               }
           }


           if (!exactFound) {
               if (bestArtist != null && bestDistance <= 10) {
                   System.out.println("❗ No exact match found. Did you mean: " + bestArtist + "?");
                   playbackController(song, bestArtist, album, genre, duration);
               } else {
                   System.out.println("⚠️ No similar artist found. Playing a random song instead...");
                   playRandomSong(conn);
               }
           }
       }
   }




   static void searchByGenre() throws SQLException {
       System.out.print("Enter genre: ");
       String inputGenre = sc.nextLine().trim();


       String query = """
SELECT s.Title AS SongTitle, ar.Name AS ArtistName, al.Title AS AlbumTitle,
              g.GenreName, s.Duration
       FROM Song s
       JOIN Album al ON s.AlbumID = al.AlbumID
       JOIN Artist ar ON al.ArtistID = ar.ArtistID
       JOIN Genre g ON s.GenreID = g.GenreID
   """;


       try (PreparedStatement stmt = conn.prepareStatement(query);
            ResultSet rs = stmt.executeQuery()) {


           String bestGenre = null, song = null, artist = null, album = null, duration = null;
           int bestDistance = Integer.MAX_VALUE;
           boolean exactFound = false;


           while (rs.next()) {
               String genreName = rs.getString("GenreName");
               if (genreName.equalsIgnoreCase(inputGenre)) {
                   playbackController(rs.getString("SongTitle"),
                           rs.getString("ArtistName"),
                           rs.getString("AlbumTitle"),
                           genreName,
                           rs.getString("Duration"));
                   exactFound = true;
                   break;
               }


               int distance = levenshteinDistance(inputGenre, genreName);
               if (distance < bestDistance) {
                   bestDistance = distance;
                   bestGenre = genreName;
                   song = rs.getString("SongTitle");
                   artist = rs.getString("ArtistName");
                   album = rs.getString("AlbumTitle");
                   duration = rs.getString("Duration");
               }
           }


           if (!exactFound) {
               if (bestGenre != null && bestDistance <= 10) {
                   System.out.println("❗ No exact match found. Did you mean: " + bestGenre + "?");
                   playbackController(song, artist, album, bestGenre, duration);
               } else {
                   System.out.println("⚠️ No similar genre found. Playing a random song instead...");
                   playRandomSong(conn);
               }
           }
       }
   }




   // ----------------------- PLAY SONGS -----------------------
   static void playSongs(ResultSet rs, String searchType) throws SQLException {
       List<String> songs = new ArrayList<>();
       List<String> artists = new ArrayList<>();
       List<String> albums = new ArrayList<>();
       List<String> genres = new ArrayList<>();
       List<String> durations = new ArrayList<>();


       while (rs.next()) {
           songs.add(rs.getString("SongTitle"));
           artists.add(rs.getString("ArtistName"));
           albums.add(rs.getString("AlbumTitle"));
           genres.add(rs.getString("GenreName"));
           durations.add(rs.getString("Duration"));
       }


       // If no songs found → play random
       if (songs.isEmpty()) {
           System.out.println("\n⚠️ No songs found for that " + searchType + ". Playing a random song instead...");
           playRandomSong(conn);
           return;
       }


       int i = 0;
       while (i < songs.size()) {
           try {
               isPaused = false;
               isStopped = false;
               playbackController(songs.get(i), artists.get(i), albums.get(i), genres.get(i), durations.get(i));
               i++; // go to next after song ends
           } catch (RuntimeException e) {
               if (e.getMessage().equals("PREVIOUS") && i > 0) i--;
               else if (e.getMessage().equals("PREVIOUS")) System.out.println("Already at first song!");
           }
       }


       System.out.println("🎶 End of playlist! Playing a random song...");
       playRandomSong(conn);
   }




   // ----------------------- RANDOM SONG FALLBACK -----------------------
   static void playRandomSong(Connection conn) throws SQLException {
       String randomQuery = """
      SELECT s.Title AS SongTitle, s.Duration, ar.Name AS ArtistName,
             a.Title AS AlbumTitle, g.GenreName
      FROM Song s
      JOIN Album a ON s.AlbumID = a.AlbumID
      JOIN Artist ar ON a.ArtistID = ar.ArtistID
      JOIN Genre g ON s.GenreID = g.GenreID
      ORDER BY RAND()
      LIMIT 1
   """;


       try (Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(randomQuery)) {


           if (rs.next()) {
               // Extract song details
               String songTitle = rs.getString("SongTitle");
               String artist = rs.getString("ArtistName");
               String album = rs.getString("AlbumTitle");
               String genre = rs.getString("GenreName");
               String duration = rs.getString("Duration");


               // ✅ Inform user before playback starts
               System.out.println("\n🎲 Random Pick 🎶");
               System.out.println("Now Playing: " + songTitle);
               System.out.println("Artist: " + artist);
               System.out.println("Album: " + album);
               System.out.println("Genre: " + genre);
               System.out.println("Duration: " + duration);
               System.out.println("----------------------------------");


               // Start playback
               playbackController(songTitle, artist, album, genre, duration);
           } else {
               System.out.println("❌ No songs available in the database.");
           }
       }
   }




   public static void playbackController(String songTitle, String artistName, String albumTitle, String genreName, String durationStr) {
       isPaused = false;
       isStopped = false;


       // Declare once
       int parsedDuration = 180; // default fallback


       // Parse safely
       try {
           if (durationStr != null && durationStr.contains(":")) { // mm:ss format
               String[] parts = durationStr.split(":");
               int minutes = Integer.parseInt(parts[0].trim());
               int seconds = Integer.parseInt(parts[1].trim());
               parsedDuration = minutes * 60 + seconds;
           } else if (durationStr != null && !durationStr.isEmpty()) {
               parsedDuration = Integer.parseInt(durationStr.trim());
           }
       } catch (Exception e) {
           System.out.println("⚠️ Invalid duration format in DB. Using default 180 seconds.");
       }


       final int durationSeconds = parsedDuration;


       System.out.println("\n🎵 Now Playing:");
       System.out.println("   Song   : " + songTitle);
       System.out.println("   Artist : " + artistName);
       System.out.println("   Album  : " + albumTitle);
       System.out.println("   Genre  : " + genreName);
       System.out.println("   Duration: " + durationSeconds + "s");


       // Mutable wrapper for elapsed time (to avoid lambda final issues)
       final int[] elapsedHolder = {0};


       Thread player = new Thread(() -> {
           try {
               while (elapsedHolder[0] < durationSeconds) {
                   synchronized (Main2.class) {
                       while (isPaused && !isStopped) {
                           Main2.class.wait();
                       }
                   }


                   if (isStopped) return;


                   elapsedHolder[0]++;
                   int elapsed = elapsedHolder[0];
                   int percent = (elapsed * 100) / durationSeconds;
                   int bars = percent / 5;
                   String progressBar = "█".repeat(bars) + "-".repeat(20 - bars);


                   System.out.print("\r▶️  [" + progressBar + "] " + percent + "% (" + elapsed + "s/" + durationSeconds + "s)");
                   Thread.sleep(1000);
               }
               System.out.println("\n✅ Song finished.");
           } catch (InterruptedException e) {
               System.out.println("\n⏹️ Playback stopped.");
           }
       });


       player.start();


       Scanner sc = new Scanner(System.in);
       while (player.isAlive()) {
           System.out.println("\n\nOptions: (P)ause | (R)esume | (B)ack to menu");
           String choice = sc.nextLine().trim().toLowerCase();


           switch (choice) {
               case "p":
                   if (!isPaused) {
                       isPaused = true;
                       System.out.println("⏸️  Paused");
                   } else {
                       System.out.println("Already paused!");
                   }
                   break;


               case "r":
                   if (isPaused) {
                       synchronized (Main2.class) {
                           isPaused = false;
                           Main2.class.notifyAll();
                       }
                       System.out.println("▶️  Resumed");
                   } else {
                       System.out.println("Already playing!");
                   }
                   break;


               case "b":
                   isStopped = true;
                   synchronized (Main2.class) {
                       Main2.class.notifyAll();
                   }
                   System.out.println("↩️  Returning to menu...");
                   return;


               default:
                   System.out.println("Invalid option. Try again.");
           }
       }
   }


   static void playlistMenu() throws SQLException {
       while (true) {
           System.out.println("\n--- PLAYLIST MENU ---");
           System.out.println("1) Create Playlist");
           System.out.println("2) View Playlists");
           System.out.println("3) Delete Playlist");
           System.out.println("4) Add Song to Playlist");
           System.out.println("5) View Songs in Playlist");
           System.out.println("6) Delete Song from Playlist");
           System.out.println("7) Back");
           System.out.print("Enter choice: ");
           int x = sc.nextInt();
           sc.nextLine();


           switch (x) {
               case 1 -> createPlaylist();
               case 2 -> viewPlaylists();
               case 3 -> deletePlaylist();
               case 4 -> addSongToPlaylist();
               case 5 -> viewSongsInPlaylist();
               case 6 -> deleteSongFromPlaylist();
               case 7 -> { return; }
               default -> System.out.println("Invalid choice!");
           }
       }
   }


   // -------- PLAYLIST OPERATIONS --------
   static void createPlaylist() throws SQLException {
       System.out.print("Enter playlist name: ");
       String name = sc.nextLine();
       String query = "INSERT INTO Playlist (UserID, Name) VALUES (?, ?)";
       try (PreparedStatement stmt = conn.prepareStatement(query)) {
           stmt.setInt(1, loggedInUserId);
           stmt.setString(2, name);
           stmt.executeUpdate();
           System.out.println("✅ Playlist created successfully!");
       }
   }


   static void viewPlaylists() throws SQLException {
       String query = "SELECT * FROM Playlist WHERE UserID = ?";
       try (PreparedStatement stmt = conn.prepareStatement(query)) {
           stmt.setInt(1, loggedInUserId);
           ResultSet rs = stmt.executeQuery();
           System.out.println("\n🎧 Your Playlists:");
           while (rs.next()) System.out.println("- " + rs.getString("Name"));
       }
   }


   static void deletePlaylist() throws SQLException {
       System.out.print("Enter the name of the playlist to delete: ");
       String playlistName = sc.nextLine().trim();


       if (playlistName.isEmpty()) {
           System.out.println("⚠️ Playlist name cannot be empty.");
           return;
       }


       // Check if playlist exists for this user
       String checkQuery = "SELECT PlaylistID FROM Playlist WHERE UserID = ? AND Name = ?";
       try (PreparedStatement checkStmt = conn.prepareStatement(checkQuery)) {
           checkStmt.setInt(1, loggedInUserId);
           checkStmt.setString(2, playlistName);
           ResultSet rs = checkStmt.executeQuery();


           if (!rs.next()) {
               System.out.println("❌ Playlist \"" + playlistName + "\" not found or does not belong to your account.");
               return;
           }


           int playlistId = rs.getInt("PlaylistID");


           System.out.print("Are you sure you want to delete playlist \"" + playlistName + "\"? (y/n): ");
           String confirm = sc.nextLine().trim().toLowerCase();


           if (!confirm.equals("y")) {
               System.out.println("❌ Deletion cancelled.");
               return;
           }


           // Delete all songs in the playlist first
           String deleteSongsQuery = "DELETE FROM Playlist_Song WHERE PlaylistID = ?";
           try (PreparedStatement delSongs = conn.prepareStatement(deleteSongsQuery)) {
               delSongs.setInt(1, playlistId);
               delSongs.executeUpdate();
           }


           // Delete the playlist itself
           String deletePlaylistQuery = "DELETE FROM Playlist WHERE PlaylistID = ?";
           try (PreparedStatement delPlaylist = conn.prepareStatement(deletePlaylistQuery)) {
               delPlaylist.setInt(1, playlistId);
               int rows = delPlaylist.executeUpdate();


               if (rows > 0) {
                   System.out.println("✅ Playlist \"" + playlistName + "\" deleted successfully!");
               } else {
                   System.out.println("❌ Failed to delete playlist.");
               }
           }
       }
   }




   static void addSongToPlaylist() throws SQLException {
       System.out.print("Enter playlist name: ");
       String playlist = sc.nextLine();


       System.out.print("Enter song title to add: ");
       String title = sc.nextLine();


       String findPlaylist = "SELECT PlaylistID FROM Playlist WHERE Name = ? AND UserID = ?";
       String findSong = "SELECT SongID FROM Song WHERE Title LIKE ? LIMIT 1";
       String insert = "INSERT INTO Playlist_Song (PlaylistID, SongID) VALUES (?, ?)";


       try (PreparedStatement ps1 = conn.prepareStatement(findPlaylist);
            PreparedStatement ps2 = conn.prepareStatement(findSong);
            PreparedStatement ps3 = conn.prepareStatement(insert)) {


           ps1.setString(1, playlist);
           ps1.setInt(2, loggedInUserId);
           ResultSet rp = ps1.executeQuery();
           if (!rp.next()) {
               System.out.println("❌ Playlist not found!");
               return;
           }
           int playlistId = rp.getInt("PlaylistID");


           ps2.setString(1, "%" + title + "%");
           ResultSet rs = ps2.executeQuery();
           if (!rs.next()) {
               System.out.println("❌ Song not found!");
               return;
           }
           int songId = rs.getInt("SongID");


           ps3.setInt(1, playlistId);
           ps3.setInt(2, songId);
           ps3.executeUpdate();


           System.out.println("✅ Song added to playlist successfully!");
       }
   }


   static void viewSongsInPlaylist() throws SQLException {
       System.out.print("Enter playlist name: ");
       String playlist = sc.nextLine();


       String query = """
          SELECT s.Title, ar.Name AS ArtistName
          FROM Playlist_Song ps
          JOIN Song s ON ps.SongID = s.SongID
          JOIN Album a ON s.AlbumID = a.AlbumID
          JOIN Artist ar ON a.ArtistID = ar.ArtistID
          JOIN Playlist p ON ps.PlaylistID = p.PlaylistID
          WHERE p.Name = ? AND p.UserID = ?
       """;


       try (PreparedStatement stmt = conn.prepareStatement(query)) {
           stmt.setString(1, playlist);
           stmt.setInt(2, loggedInUserId);
           ResultSet rs = stmt.executeQuery();
           System.out.println("\n🎵 Songs in Playlist '" + playlist + "':");
           boolean found = false;
           while (rs.next()) {
               found = true;
               System.out.println("- " + rs.getString("Title") + " by " + rs.getString("ArtistName"));
           }
           if (!found) System.out.println("❌ No songs in this playlist.");
       }
   }


   static void deleteSongFromPlaylist() throws SQLException {
       System.out.print("Enter playlist name: ");
       String playlist = sc.nextLine();


       System.out.print("Enter song title to delete: ");
       String title = sc.nextLine();


       String query = """
          DELETE ps FROM Playlist_Song ps
          JOIN Playlist p ON ps.PlaylistID = p.PlaylistID
          JOIN Song s ON ps.SongID = s.SongID
          WHERE p.Name = ? AND p.UserID = ? AND s.Title LIKE ?
       """;


       try (PreparedStatement stmt = conn.prepareStatement(query)) {
           stmt.setString(1, playlist);
           stmt.setInt(2, loggedInUserId);
           stmt.setString(3, "%" + title + "%");
           int rows = stmt.executeUpdate();
           if (rows > 0) System.out.println("✅ Song deleted successfully!");
           else System.out.println("❌ Song not found in playlist.");
       }
   }






   static void subscription() {
       while (true) {
           System.out.println("\n===== SUBSCRIPTION MENU =====");
           System.out.println("1. View All Plans");
           System.out.println("2. Activate a Plan");
           System.out.println("3. Cancel Subscription");
           System.out.println("4. Back");
           System.out.print("Enter choice: ");
           int choice = sc.nextInt();
           sc.nextLine();


           switch (choice) {
               case 1 -> viewPlans();
               case 2 -> activatePlan();
               case 3 -> cancelSubscription();
               case 4 -> { return; }
               default -> System.out.println("Invalid choice!");
           }
       }
   }


   static void viewPlans() {
       try (Statement stmt = conn.createStatement()) {
           ResultSet rs = stmt.executeQuery("SELECT * FROM Subscription_Plan");
           System.out.println("\nAvailable Plans:");
           while (rs.next()) {
               System.out.println("Plan ID: " + rs.getInt("PlanID"));
               System.out.println("Type: " + rs.getString("PlanType"));
               System.out.println("Price: ₹" + rs.getDouble("MonthlyPrice"));
               System.out.println("Max Devices: " + rs.getInt("MaxDevices"));
               System.out.println("Audio Quality: " + rs.getString("AudioQuality"));
               System.out.println("----------------------");
           }
       } catch (SQLException e) {
           System.out.println("Error fetching plans: " + e.getMessage());
       }
   }
   // show a short summary of plans to help user choose
   static void viewPlanSummary() {
       try (Statement stmt = conn.createStatement()) {
           ResultSet rs = stmt.executeQuery("SELECT PlanID, PlanType, MonthlyPrice FROM Subscription_Plan");
           System.out.println("\nAvailable Plans (summary):");
           System.out.println("-------------------------------------------");
           System.out.printf("%-8s %-30s %10s%n", "PlanID", "Plan Type", "Price (₹)");
           System.out.println("-------------------------------------------");
           while (rs.next()) {
               System.out.printf("%-8d %-30s %10.2f%n",
                       rs.getInt("PlanID"),
                       rs.getString("PlanType"),
                       rs.getDouble("MonthlyPrice"));
           }
           System.out.println("-------------------------------------------");
       } catch (SQLException e) {
           System.out.println("Error fetching plans: " + e.getMessage());
       }
   }


   // simulate a payment - returns true if payment "succeeds"
   static boolean simulatePayment(double amount) {
       System.out.print("Proceed to payment of ₹" + String.format("%.2f", amount) + "? (yes/no): ");
       String resp = sc.nextLine().trim().toLowerCase();
       if (!resp.equals("yes")) {
           System.out.println("Payment cancelled.\n");
           return false;
       }


       // simulate processing delay
       System.out.println("Processing payment...");
       try { Thread.sleep(800); } catch (InterruptedException ignored) {}
       // optionally, you can randomize failure for demo/testing, but we'll assume success:
       System.out.println("✅ Payment successful!\n");
       return true;
   }


   static void activatePlan() {
       try {
           // 1️⃣ Show summarized plans
           viewPlanSummary();


           System.out.print("Enter Plan ID to activate: ");
           int planId = sc.nextInt();
           sc.nextLine(); // consume newline


           // 2️⃣ Fetch plan details (price, name) for confirmation
           String planQuery = "SELECT PlanType, MonthlyPrice FROM Subscription_Plan WHERE PlanID = ?";
           try (PreparedStatement planStmt = conn.prepareStatement(planQuery)) {
               planStmt.setInt(1, planId);
               ResultSet prs = planStmt.executeQuery();
               if (!prs.next()) {
                   System.out.println("❌ Invalid Plan ID.\n");
                   return;
               }


               String planType = prs.getString("PlanType");
               double price = prs.getDouble("MonthlyPrice");


               System.out.printf("\nSelected Plan: %s (₹%.2f/month)\n", planType, price);


               // 3️⃣ Ask for payment (simulation)
               if (!simulatePayment(price)) return;


               // 4️⃣ Perform DB insertions inside a transaction
               boolean oldAutoCommit = conn.getAutoCommit();
               conn.setAutoCommit(false);


               try {
                   // 👉 Insert into User_Subscription
                   String subQuery = "INSERT INTO User_Subscription (UserID, PlanID, StartDate, PaymentStatus) VALUES (?, ?, CURDATE(), 'Completed')";
                   int subscriptionId = -1;


                   try (PreparedStatement ps = conn.prepareStatement(subQuery, Statement.RETURN_GENERATED_KEYS)) {
                       ps.setInt(1, loggedInUserId);
                       ps.setInt(2, planId);
                       int rows = ps.executeUpdate();
                       if (rows <= 0) throw new SQLException("Failed to create subscription record.");


                       // Get the generated SubscriptionID
                       ResultSet keys = ps.getGeneratedKeys();
                       if (keys.next()) subscriptionId = keys.getInt(1);
                       else throw new SQLException("Failed to retrieve SubscriptionID.");
                   }


                   // 👉 Record payment linked to that subscription
                   String payQuery = "INSERT INTO Payment (SubscriptionID, Amount, PaymentDate, PaymentMethod, Status) VALUES (?, ?, CURDATE(), 'Online', 'Completed')";
                   try (PreparedStatement payStmt = conn.prepareStatement(payQuery)) {
                       payStmt.setInt(1, subscriptionId);
                       payStmt.setDouble(2, price);
                       int prow = payStmt.executeUpdate();
                       if (prow <= 0) throw new SQLException("Failed to record payment.");
                   }


                   // Commit transaction
                   conn.commit();
                   System.out.println("🎉 Subscription activated and payment recorded successfully!\n");


               } catch (SQLException ex) {
                   conn.rollback();
                   System.out.println("❌ Transaction failed, rolled back: " + ex.getMessage());
               } finally {
                   conn.setAutoCommit(oldAutoCommit);
               }
           }
       } catch (SQLException e) {
           System.out.println("Database error: " + e.getMessage());
       }
   }






   static void cancelSubscription() {
       try {
           String query = "UPDATE User_Subscription SET EndDate = CURDATE() WHERE UserID = ? AND EndDate IS NULL";
           try (PreparedStatement ps = conn.prepareStatement(query)) {
               ps.setInt(1, loggedInUserId);
               int rows = ps.executeUpdate();
               if (rows > 0)
                   System.out.println("Subscription cancelled.");
               else
                   System.out.println("No active subscription found.");
           }
       } catch (SQLException e) {
           System.out.println("Database error: " + e.getMessage());
       }
   }


   static void giveReview() throws SQLException {
       System.out.print("Enter song name to review: ");
       String songName = sc.nextLine();


       // Search for the song (case-insensitive and allow partial matches)
       String findSong = """
      SELECT SongID, Title
      FROM Song
      WHERE LOWER(Title) LIKE LOWER(?)
      LIMIT 1
   """;


       int songId = -1;
       String foundTitle = null;


       try (PreparedStatement stmt = conn.prepareStatement(findSong)) {
           stmt.setString(1, "%" + songName + "%");
           ResultSet rs = stmt.executeQuery();


           if (rs.next()) {
               songId = rs.getInt("SongID");
               foundTitle = rs.getString("Title");
           } else {
               System.out.println("❌ No song found with that name.");
               return;
           }
       }


       // Ask for rating and comment
       int rating;
       while (true) {
           System.out.print("Enter rating (1–5): ");
           try {
               rating = Integer.parseInt(sc.nextLine());
               if (rating >= 1 && rating <= 5) break;
               else System.out.println("⚠️ Rating must be between 1 and 5.");
           } catch (NumberFormatException e) {
               System.out.println("⚠️ Enter a valid number.");
           }
       }


       System.out.print("Enter your comment: ");
       String comment = sc.nextLine();


       // Try to insert the review (trigger will prevent duplicates)
       String insertReview = "INSERT INTO Review (UserID, SongID, Rating, Comment, ReviewDate) VALUES (?, ?, ?, ?, CURDATE())";


       try (PreparedStatement stmt = conn.prepareStatement(insertReview)) {
           stmt.setInt(1, loggedInUserId);
           stmt.setInt(2, songId);
           stmt.setInt(3, rating);
           stmt.setString(4, comment);
           stmt.executeUpdate();


           System.out.println("✅ Review added successfully for '" + foundTitle + "'.");
       } catch (SQLException e) {
           if (e.getMessage().contains("already submitted a review")) {
               System.out.println("⚠️ You have already submitted a review for this song.");
           } else {
               System.out.println("❌ Error adding review: " + e.getMessage());
           }
       }
   }


   static void checkAverageRating() throws SQLException {
       System.out.print("Enter song name: ");
       String songName = sc.nextLine();


       // Step 1: Find song by name (case-insensitive)
       String findSong = """
      SELECT SongID, Title
      FROM Song
      WHERE LOWER(Title) LIKE LOWER(?)
      LIMIT 1
   """;


       int songId = -1;
       String foundTitle = null;


       try (PreparedStatement stmt = conn.prepareStatement(findSong)) {
           stmt.setString(1, "%" + songName + "%");
           ResultSet rs = stmt.executeQuery();


           if (rs.next()) {
               songId = rs.getInt("SongID");
               foundTitle = rs.getString("Title");
           } else {
               System.out.println("❌ No song found with that name.");
               return;
           }
       }


       // Step 2: Call MySQL function to get average rating
       String callFunction = "SELECT Fn_Get_Average_Song_Rating(?) AS AvgRating";


       try (PreparedStatement stmt = conn.prepareStatement(callFunction)) {
           stmt.setInt(1, songId);
           ResultSet rs = stmt.executeQuery();


           if (rs.next()) {
               double avgRating = rs.getDouble("AvgRating");


               if (avgRating == 0.0)
                   System.out.println("⭐ No reviews yet for '" + foundTitle + "'.");
               else
                   System.out.printf("⭐ Average rating for '%s' is: %.2f / 5.00%n", foundTitle, avgRating);
           }
       }
   }


}

