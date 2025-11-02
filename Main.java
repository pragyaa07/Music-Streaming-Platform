import java.sql.*;
import java.util.*;

public class Main {
    String url = "jdbc:mysql://localhost:3306/music_streaming?useSSL=false&allowPublicKeyRetrieval=true";
    String user = "root";
    String pass = "aygarp";
    static Scanner sc=new Scanner(System.in);
    static Connection conn = null;
    static int loggedInUserId = -1;

    public static void main(String[] args) {
        String url = "jdbc:mysql://localhost:3306/music_streaming?useSSL=false&allowPublicKeyRetrieval=true";
        String user = "root";
        String pass = "aygarp";

        try {
            // Load the JDBC driver
            Class.forName("com.mysql.cj.jdbc.Driver");

            // Connect to database
            conn = DriverManager.getConnection(url, user, pass);
            System.out.println("Connected to MySQL successfully!");

            // Close connection
            conn.close();
        } catch (Exception e) {
            System.out.println("Connection failed: " + e.getMessage());
        }
    }

    static void afterLoginMenu() throws SQLException {
        while (true) {
            System.out.println("--- MAIN MENU ---");
            System.out.println("1) Play");
            System.out.println("2) Create Playlist");
            System.out.println("3) View Playlists");
            System.out.println("4) Premium Plan");
            System.out.println("5) Logout");
            System.out.print("Enter choice: ");
            int x = sc.nextInt();
            sc.nextLine();

            switch (x) {
                case 1 -> playMenu();
                case 2 -> createPlaylist();
                case 3 -> viewPlaylists();
                case 4 -> activatePremium();
                case 5 -> {
                    System.out.println("Logged out successfully!");
                    return;
                }
                default -> System.out.println("Invalid choice! Enter valid input.");
            }
        }
    }

    static void playMenu() throws SQLException {
        System.out.println("--- PLAY MENU ---");
        System.out.println("1) Search by Song Name");
        System.out.println("2) Search by Artist");
        System.out.println("3) Search by Genre");
        System.out.println("4) Back");
        System.out.print("Enter choice: ");
        int x = sc.nextInt();
        sc.nextLine();

        switch (x) {
            case 1 -> searchSongByName();
            case 2 -> searchByArtist();
            case 3 -> searchByGenre();
            case 4 -> { return; }
            default -> System.out.println("Invalid option!");
        }
    }

    static void searchSongByName() throws SQLException {
        System.out.print("Enter song name: ");
        String name = sc.nextLine();
        String query = "SELECT * FROM Song WHERE Title LIKE ?";
        try (PreparedStatement stmt = conn.prepareStatement(query)) {
            stmt.setString(1, "%" + name + "%");
            ResultSet rs = stmt.executeQuery();
            playSongs(rs);
        }
    }

    static void searchByArtist() throws SQLException {
        System.out.print("Enter artist name: ");
        String artist = sc.nextLine();
        String query = "SELECT * FROM Song WHERE Artist LIKE ?";
        try (PreparedStatement stmt = conn.prepareStatement(query)) {
            stmt.setString(1, "%" + artist + "%");
            ResultSet rs = stmt.executeQuery();
            playSongs(rs);
        }
    }

    static void searchByGenre() throws SQLException {
        System.out.print("Enter genre: ");
        String genre = sc.nextLine();
        String query = "SELECT * FROM Song WHERE Genre LIKE ?";
        try (PreparedStatement stmt = conn.prepareStatement(query)) {
            stmt.setString(1, "%" + genre + "%");
            ResultSet rs = stmt.executeQuery();
            playSongs(rs);
        }
    }

    static void playSongs(ResultSet rs) throws SQLException {
        List<String> songs = new ArrayList<>();
        List<String> artists = new ArrayList<>();

        // Store both song title and artist
        while (rs.next()) {
            songs.add(rs.getString("Title"));
            artists.add(rs.getString("Artist"));
        }

        if (songs.isEmpty()) {
            System.out.println("No songs found!");
            return;
        }
        System.out.println("\nFound " + songs.size() + " song(s)\n");

        int i = 0;
        while (i < songs.size()) {
            System.out.println(" Now playing: " + songs.get(i) + " by: " + artists.get(i));
            System.out.println("   [Song " + (i+ 1) + " of " + songs.size() + "]");
            System.out.print("\nOptions: (n)ext, (p)revious, (q)uit: ");
            String input = sc.nextLine().trim().toLowerCase();

            switch (input) {
                case "n" -> {
                    i++;
                    if (i>= songs.size()) {
                        System.out.println("End of playlist!");
                        return;
                    }
                }
                case "p" -> {
                    if (i> 0) {
                        i--;
                    } else {
                        System.out.println("Already at first song!");
                    }
                }
                case "q" -> {
                    System.out.println("Stopped playback.");
                    return;
                }
                default -> System.out.println("Invalid Input!");
            }
        }
    }

    static void createPlaylist() throws SQLException {
        System.out.print("Enter playlist name: ");
        String name = sc.nextLine();
        String query = "INSERT INTO Playlist (UserID, Name) VALUES (?, ?)";
        try (PreparedStatement stmt = conn.prepareStatement(query)) {
            stmt.setInt(1, loggedInUserId);
            stmt.setString(2, name);
            stmt.executeUpdate();
            System.out.println("Playlist created successfully!");
        }
    }

    static void viewPlaylists() throws SQLException {
        String query = "SELECT * FROM Playlist WHERE UserID = ?";
        try (PreparedStatement stmt = conn.prepareStatement(query)) {
            stmt.setInt(1, loggedInUserId);
            ResultSet rs = stmt.executeQuery();
            System.out.println("\nYour Playlists:");
            while (rs.next()) {
                System.out.println("- " + rs.getString("Name"));
            }
        }
    }

}




